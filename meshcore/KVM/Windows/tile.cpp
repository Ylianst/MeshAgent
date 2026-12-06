/*   
Copyright 2006 - 2022 Intel Corporation

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

	http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

#if defined(_LINKVM)

#include <stdio.h>
#include "tile.h"
#include <gdiplus.h>
#include "meshcore/meshdefines.h"
#include <setjmp.h>
#include "lib-jpeg-turbo/includes/jpeglib.h"
#include "lib-jpeg-turbo/includes/jerror.h"
#include "dxgi_capture.h"
#include "../kvm_scale.h"
using namespace Gdiplus;

#if defined(WIN32) && !defined(_WIN32_WCE) && !defined(_MINCORE)
#define _CRTDBG_MAP_ALLOC
#include <crtdbg.h>
#endif

// #define KVMDEBUGENABLED 1

#ifdef KVMDEBUGENABLED
extern "C"
{
extern void KvmCriticalLog(const char* msg, const char* file, int line, int user1, int user2);
#define KVMDEBUG(m,u) { KvmCriticalLog(m, __FILE__, __LINE__, u, GetLastError()); printf("TVMMSG: %s (%d,%d).\r\n", m, (int)u, (int)GetLastError()); }
#define KVMDEBUG2(x) x
}
#else
#define KVMDEBUG(m, u)
#define KVMDEBUG2(x)
#endif

extern "C"
{
#include "microstack/ILibCrypto.h"
int TILE_WIDTH = 0;			// Set in initialize_gdiplus()
int TILE_HEIGHT = 0;
int TILE_WIDTH_COUNT = 0;	// Set in tile_info_alloc() for the scaled screen
int TILE_HEIGHT_COUNT = 0;
extern int SCREEN_WIDTH;
extern int SCREEN_HEIGHT;
extern int SCREEN_X;
extern int SCREEN_Y;
extern int SCALED_WIDTH;
extern int SCALED_HEIGHT;
extern int PIXEL_SIZE;
extern int SCALING_FACTOR;
extern int SCALING_FACTOR_NEW;
extern int FRAME_RATE_TIMER;
}

// Used with setting up a GDI+ session.
GdiplusStartupInput gdiplusStartupInput;
ULONG_PTR gdiplusToken;
HDC hDesktopDC;
HDC hCaptureDC;
HBITMAP hCapturedBitmap;
//HDC hdc;
CLSID encoderClsid;
ULONG encCompression = 50; // Image compression
EncoderParameters encParam;
// The viewer's choice, set from the input thread, while encoderClsid is looked up on the KVM thread only, after GdiplusStartup.
// In console mode a compression command can arrive before GdiplusStartup, and GDI+ called that early crashed the agent.
volatile LONG tileEncoderType = 1; // The type numbers of set_tile_compression()
int encoderClsidType = 0;

LPVOID tilebuffer = NULL;
unsigned int tilebuffersize = 0;

// The captured frame, kept across frames and freed in teardown_gdiplus()
void *captureBuffer = NULL;
long long captureBufferSize = 0;
int capturedWidth = 0;
int capturedHeight = 0;

// Set while captureBuffer holds the last DXGI frame, cleared when GDI writes into it
int captureHoldsDxgiFrame = 0;

// Used to obtain the GUID for the image encoder.
int GetEncoderClsid(const WCHAR* format, CLSID* pClsid)
{
	unsigned int num = 0, size = 0;
	ImageCodecInfo* pImageCodecInfo = NULL;

	GetImageEncodersSize(&num, &size);
	if (size == 0) return -1;

	if ((pImageCodecInfo = (ImageCodecInfo*)(malloc(size))) == NULL) return -1;
	GetImageEncoders(num, size, pImageCodecInfo);

	for (unsigned int j = 0; j < num; ++j)
	{
		if (wcsncmp(pImageCodecInfo[j].MimeType, format, size) == 0)
		{
			*pClsid = pImageCodecInfo[j].Clsid;
			free(pImageCodecInfo);
			return j;
		}
	}

	free(pImageCodecInfo);
	return -1;
}

// Adjusts the screen size(width or height) to be exactly divisible by TILE_WIDTH
int adjust_screen_size(int pixles) 
{
	int extra = pixles % TILE_WIDTH; // Assuming tile width and height will remain the same.
	if (extra != 0) return pixles + TILE_WIDTH - extra;
	return pixles;
}

// Extracts the required tile buffer from the desktop buffer
int get_tile_buffer(int x, int y, void **buffer, void *desktop, int tilewidth, int tileheight) 
{
	void *target = *buffer;
	for (int height = adjust_screen_size(SCALED_HEIGHT) - y - tileheight; height < adjust_screen_size(SCALED_HEIGHT) - y; height++)
	{
		memcpy_s(target, tilebuffersize, (const void *)((unsigned char *)desktop + (((height * adjust_screen_size(SCALED_WIDTH)) + x) * PIXEL_SIZE) ), (size_t)(tilewidth * PIXEL_SIZE));
		target = (void *) ((unsigned char *)target + tilewidth * PIXEL_SIZE);
	}
	return 0;
}

#define TILE_HEADER_SIZE 8
#define TILE_JUMBO_HEADER_SIZE 16
#define TILE_JUMBO_LIMIT 65500
#define TILE_JPEG_START_SIZE 4096
#define TILE_JPEG_OPTIMIZE_MAX_AREA (128 * 128)

// libjpeg writes the JPEG straight into the tile packet, behind room for the 8-byte header.
// Static, because the error branch reads it after the longjmp(), and only the KVM thread encodes.
// Two compress objects are kept across rectangles, because optimized Huffman tables replace the standard ones in the object that built them.
static struct
{
	struct jpeg_compress_struct cinfo[2];	// [0] standard tables, [1] tables built for each rectangle
	int created[2];
	int quality[2];							// The settings each object was set up with
	int pixelSize[2];
	struct jpeg_error_mgr err;
	jmp_buf jump;
	struct jpeg_destination_mgr dest;
	unsigned char *packet;
	size_t capacity;
} tileJpeg;

// Replaces libjpeg's error_exit(), which calls exit() and would end the KVM slave
static void tile_jpeg_error_exit(j_common_ptr cinfo)
{
	UNREFERENCED_PARAMETER(cinfo);
	longjmp(tileJpeg.jump, 1);
}

static void tile_jpeg_output_message(j_common_ptr cinfo)
{
	UNREFERENCED_PARAMETER(cinfo);
}

static void tile_jpeg_dest_init(j_compress_ptr cinfo)
{
	UNREFERENCED_PARAMETER(cinfo);
	tileJpeg.dest.next_output_byte = tileJpeg.packet + TILE_HEADER_SIZE;
	tileJpeg.dest.free_in_buffer = tileJpeg.capacity - TILE_HEADER_SIZE;
}

// libjpeg calls this with the whole buffer used, whatever next_output_byte and free_in_buffer say at that moment.
// When realloc() fails the old packet stays valid, and the error branch of tile_jpeg_encode() frees it.
static boolean tile_jpeg_dest_grow(j_compress_ptr cinfo)
{
	size_t used = tileJpeg.capacity;
	unsigned char *grown = (unsigned char*)realloc(tileJpeg.packet, used * 2);
	if (grown == NULL) { ERREXIT1(cinfo, JERR_OUT_OF_MEMORY, 10); }
	tileJpeg.packet = grown;
	tileJpeg.capacity = used * 2;
	tileJpeg.dest.next_output_byte = grown + used;
	tileJpeg.dest.free_in_buffer = used;
	return TRUE;
}

static void tile_jpeg_dest_term(j_compress_ptr cinfo)
{
	UNREFERENCED_PARAMETER(cinfo);
}

// Encodes a rectangle straight from the bottom-up desktop buffer into a malloc'd tile packet, with the header still to be written.
// Returns NULL when libjpeg reported an error or memory ran out
static char* tile_jpeg_encode(int x, int y, int width, int height, void *desktop, unsigned long *jpegSize)
{
	size_t stride = (size_t)adjust_screen_size(SCALED_WIDTH) * PIXEL_SIZE;
	JSAMPROW top, row;
	unsigned char *packet, *grown;
	size_t size;
	int quality = (int)encCompression;
	// Huffman tables built for each rectangle up to 128x128, where the standard tables are a large share of a small JPEG.
	// Larger rectangles gain less for the second pass over the data.
	int optimize = ((long long)width * height <= TILE_JPEG_OPTIMIZE_MAX_AREA) ? 1 : 0;
	struct jpeg_compress_struct *cinfo = &tileJpeg.cinfo[optimize];

	if (!tileJpeg.created[optimize])
	{
		// jpeg_create_compress() keeps cinfo.err, both objects share the error and destination managers
		cinfo->err = jpeg_std_error(&tileJpeg.err);
		tileJpeg.err.error_exit = tile_jpeg_error_exit;
		tileJpeg.err.output_message = tile_jpeg_output_message;
		tileJpeg.dest.init_destination = tile_jpeg_dest_init;
		tileJpeg.dest.empty_output_buffer = tile_jpeg_dest_grow;
		tileJpeg.dest.term_destination = tile_jpeg_dest_term;
		if (setjmp(tileJpeg.jump))
		{
			jpeg_destroy_compress(cinfo);
			return NULL;
		}
		jpeg_create_compress(cinfo);
		cinfo->dest = &tileJpeg.dest;
		tileJpeg.created[optimize] = 1;
		tileJpeg.quality[optimize] = 0;
	}

	tileJpeg.capacity = TILE_JPEG_START_SIZE;
	if ((tileJpeg.packet = (unsigned char*)malloc(tileJpeg.capacity)) == NULL) { return NULL; }
	if (setjmp(tileJpeg.jump))
	{
		// Ends this image only, the object and its settings stay for the next rectangle
		jpeg_abort_compress(cinfo);
		free(tileJpeg.packet);
		tileJpeg.packet = NULL;
		return NULL;
	}

	cinfo->image_width = width;
	cinfo->image_height = height;
	// The settings stay in the object, so they are only set again when the quality or the pixel format changed
	if (tileJpeg.quality[optimize] != quality || tileJpeg.pixelSize[optimize] != PIXEL_SIZE)
	{
		tileJpeg.quality[optimize] = 0;
		cinfo->input_components = PIXEL_SIZE;
		cinfo->in_color_space = (PIXEL_SIZE == 4) ? JCS_EXT_BGRX : JCS_EXT_BGR;
		jpeg_set_defaults(cinfo);
		// 4:4:4 like Linux and macOS, not the 4:2:0 of the defaults and of the old GDI+ encoder.
		// 4:2:0 averages the colour over 2x2 pixels, and a text stroke is thinner than that, so coloured text turned dull and dark.
		for (int c = 0; c < 3; c++) { cinfo->comp_info[c].h_samp_factor = 1; cinfo->comp_info[c].v_samp_factor = 1; }
		// No 18-byte JFIF block in every tile. Without it, decoders still take 3 components with IDs 1 to 3 as YCbCr.
		cinfo->write_JFIF_header = FALSE;
		cinfo->optimize_coding = optimize ? TRUE : FALSE;
		jpeg_set_quality(cinfo, quality, TRUE);
		tileJpeg.quality[optimize] = quality;
		tileJpeg.pixelSize[optimize] = PIXEL_SIZE;
	}
	jpeg_start_compress(cinfo, TRUE);

	// The top row of the rectangle is its last row in the buffer, so the rows are walked backwards
	top = (JSAMPROW)desktop + (size_t)(adjust_screen_size(SCALED_HEIGHT) - 1 - y) * stride + (size_t)x * PIXEL_SIZE;
	while (cinfo->next_scanline < cinfo->image_height)
	{
		row = top - cinfo->next_scanline * stride;
		jpeg_write_scanlines(cinfo, &row, 1);
	}

	jpeg_finish_compress(cinfo);

	packet = tileJpeg.packet;
	tileJpeg.packet = NULL;
	size = tileJpeg.capacity - tileJpeg.dest.free_in_buffer - TILE_HEADER_SIZE;
	if (size > TILE_JUMBO_LIMIT)
	{
		// The jumbo header is longer, so the JPEG moves up behind it
		if (tileJpeg.capacity < size + TILE_JUMBO_HEADER_SIZE)
		{
			if ((grown = (unsigned char*)realloc(packet, size + TILE_JUMBO_HEADER_SIZE)) == NULL) { free(packet); return NULL; }
			packet = grown;
		}
		memmove_s(packet + TILE_JUMBO_HEADER_SIZE, size, packet + TILE_HEADER_SIZE, size);
	}
	*jpegSize = (unsigned long)size;
	return (char*)packet;
}

static void tile_jpeg_free(void)
{
	for (int i = 0; i < 2; i++)
	{
		if (tileJpeg.created[i]) { jpeg_destroy_compress(&tileJpeg.cinfo[i]); tileJpeg.created[i] = 0; }
	}
}

// Writes the tile header in front of the encoded image, a jumbo header when it is over 65500 bytes
static void set_tile_header(char *Tile, DWORD jpegSize, int x, int y, void **buffer, long long *bufferSize)
{
	*buffer = (unsigned char*)Tile;
	*bufferSize = jpegSize + (jpegSize > TILE_JUMBO_LIMIT ? TILE_JUMBO_HEADER_SIZE : TILE_HEADER_SIZE);

	if (jpegSize > TILE_JUMBO_LIMIT)
	{
		((unsigned short*)*buffer)[0] = (unsigned short)htons((unsigned short)MNG_JUMBO);		// Write the type
		((unsigned short*)*buffer)[1] = (unsigned short)htons((unsigned short)8);				// Write the size
		((unsigned int*)*buffer)[1]   = (unsigned int)htonl(jpegSize + 8);						// Size of the Next Packet
		((unsigned short*)*buffer)[4] = (unsigned short)htons((unsigned short)MNG_KVM_PICTURE);	// Write the type
		((unsigned short*)*buffer)[5] = 0;														// RESERVED
		((unsigned short*)*buffer)[6] = (unsigned short)htons((unsigned short)x);				// X position
		((unsigned short*)*buffer)[7] = (unsigned short)htons((unsigned short)y);				// Y position
	}
	else
	{
		((unsigned short*)*buffer)[0] = (unsigned short)htons((unsigned short)MNG_KVM_PICTURE);	// Write the type
		((unsigned short*)*buffer)[1] = (unsigned short)htons((unsigned short)*bufferSize);		// Write the size
		((unsigned short*)*buffer)[2] = (unsigned short)htons((unsigned short)x);				// X position
		((unsigned short*)*buffer)[3] = (unsigned short)htons((unsigned short)y);				// Y position
	}
}

// *buffer != NULL if everything was good
void calc_opt_compr_send(int x, int y, int captureWidth, int captureHeight, void* desktop, void ** buffer, long long *bufferSize)
{
	BITMAPINFO bmpInfo;
	LARGE_INTEGER Offset;
	BITMAPFILEHEADER bmpFileHeader;
	*buffer = NULL;
	*bufferSize = 0;

	KVMDEBUG("calc_opt_compr_send()", 0);

	// JPEG goes through libjpeg, which reads the desktop buffer in place. The buffer is always 24 or 32 bits per pixel,
	// so GDI+ below only stays for PNG and TIFF.
	int encoderType = (int)tileEncoderType;
	if (encoderType == 1)
	{
		unsigned long encodedSize = 0;
		char *packet = tile_jpeg_encode(x, y, captureWidth, captureHeight, desktop, &encodedSize);
		if (packet == NULL)
		{
			KVMDEBUG("tile_jpeg_encode() failed", 0);
			ILibCriticalLog(NULL, __FILE__, __LINE__, 252, 0);
			return;
		}
		set_tile_header(packet, (DWORD)encodedSize, x, y, buffer, bufferSize);
		return;
	}

	if (encoderClsidType != encoderType)
	{
		GetEncoderClsid(encoderType == 2 ? L"image/png" : L"image/tiff", &encoderClsid);
		encoderClsidType = encoderType;
	}

	// Get the bmpInfo structure
	bmpInfo = get_bmp_info(captureWidth, captureHeight);

	// Make sure a tile buffer is available. Most of the time, this is skipped.
	if (tilebuffersize != bmpInfo.bmiHeader.biSizeImage)
	{
		if (tilebuffer != NULL) free(tilebuffer);
		tilebuffersize = 0;
		if ((tilebuffer = malloc(bmpInfo.bmiHeader.biSizeImage)) == NULL) return;
		tilebuffersize = bmpInfo.bmiHeader.biSizeImage;
	}

	// Get the final coalesced tile
	get_tile_buffer(x, y, &tilebuffer, desktop, captureWidth, captureHeight);

	bmpFileHeader.bfReserved1 = 0;
	bmpFileHeader.bfReserved2 = 0;
	bmpFileHeader.bfSize = sizeof(BITMAPFILEHEADER) + sizeof(BITMAPINFOHEADER) + bmpInfo.bmiHeader.biSizeImage;
	bmpFileHeader.bfType = 'MB';
	bmpFileHeader.bfOffBits = sizeof(BITMAPFILEHEADER) + sizeof(BITMAPINFOHEADER);

	// Construct stream object.
	IStream* bmpStream = NULL;
	if (CreateStreamOnHGlobal(NULL, TRUE, (LPSTREAM*)&bmpStream) != S_OK)
	{
		KVMDEBUG("CreateStreamOnHGlobal() failed", 0);
		ILibCriticalLog(NULL, __FILE__, __LINE__, 252, GetLastError());
		return;
	}

	// Write entire contents of the source BMP into this stream.
	bmpStream->Write(&bmpFileHeader, sizeof(BITMAPFILEHEADER), NULL);
	bmpStream->Write(&bmpInfo, sizeof(BITMAPINFOHEADER), NULL);
	bmpStream->Write(tilebuffer, bmpInfo.bmiHeader.biSizeImage, NULL);

	// Move the stream pointer to the beginning of the stream.
	Offset.QuadPart = 0;
	if (bmpStream->Seek(Offset, STREAM_SEEK_SET, NULL) != S_OK)
	{
		KVMDEBUG("bmpStream->Seek() failed", 0);
		bmpStream->Release();
		ILibCriticalLog(NULL, __FILE__, __LINE__, 252, GetLastError());
		return;
	}

	// Construct GDI+ Image object from the BMP stream.
	Gdiplus::Image* DIBImage = Gdiplus::Image::FromStream(bmpStream);

	// Create stream to receive the encoded JPEG.
	IStream* jpegStream = NULL;
	if (CreateStreamOnHGlobal(NULL, TRUE, (LPSTREAM*)&jpegStream) != S_OK)
	{
		KVMDEBUG("CreateStreamOnHGlobal() failed", 0);
		delete DIBImage;
		bmpStream->Release();
		ILibCriticalLog(NULL, __FILE__, __LINE__, 252, GetLastError());
		return;
	}

	// Save image stream into the stream object.
	Status SaveStatus = DIBImage->Save(jpegStream, &encoderClsid, &encParam);
	if (SaveStatus != S_OK)
	{
		KVMDEBUG("DIBImage->Save() failed", 0);
		delete DIBImage;
		bmpStream->Release();
		jpegStream->Release();
		ILibCriticalLog(NULL, __FILE__, __LINE__, 252, GetLastError());
		return;
	}

	// Get the size of the output stream
	ULARGE_INTEGER Size;
	Offset.QuadPart = 0;
	if (jpegStream->Seek(Offset, STREAM_SEEK_END, &Size) != S_OK)
	{
		KVMDEBUG("jpegStream->Save() failed", 0);
		delete DIBImage;
		bmpStream->Release();
		jpegStream->Release();
		ILibCriticalLog(NULL, __FILE__, __LINE__, 252, GetLastError());
		return;
	}       

	// Move the image stream's pointer to its beginning.
	Offset.QuadPart = 0;
	if (jpegStream->Seek(Offset, STREAM_SEEK_SET, NULL) != S_OK)
	{
		KVMDEBUG("jpegStream->Seek() failed", 0);
		delete DIBImage;
		bmpStream->Release();
		jpegStream->Release();
		ILibCriticalLog(NULL, __FILE__, __LINE__, 252, GetLastError());
		return;
	}        

	// A JPEG over 65500 bytes goes out as a jumbo packet
	DWORD jpegSize = (DWORD)Size.QuadPart;

	// Save the image stream in memory.
	char* Tile = (char*)ILibMemory_Allocate(jpegSize + (jpegSize > TILE_JUMBO_LIMIT ? TILE_JUMBO_HEADER_SIZE : TILE_HEADER_SIZE), 0, NULL, NULL);
	if (jpegStream->Read(Tile + (jpegSize > TILE_JUMBO_LIMIT ? TILE_JUMBO_HEADER_SIZE : TILE_HEADER_SIZE), jpegSize, NULL) != S_OK)
	{
		KVMDEBUG("jpegStream->Read() failed", 0);
		delete DIBImage;
		free(Tile);
		bmpStream->Release();
		jpegStream->Release();
		ILibCriticalLog(NULL, __FILE__, __LINE__, 252, GetLastError());
		return;
	}

	// Cleanup
	delete DIBImage;
	bmpStream->Release();
	jpegStream->Release();

	set_tile_header(Tile, jpegSize, x, y, buffer, bufferSize);
	return;
}

struct tileInfo_t {
	unsigned char stale;	// 1 when the reference frame does not hold this tile, so it counts as changed
	unsigned char check;	// 1 when the capture reported a change under this tile, so the next pass compares it
	unsigned char flags;	// See TILE_FLAGS_ENUM
};

enum TILE_FLAGS_ENUM {
	TILE_DONE = 0,			// Nothing to send, the tile is unchanged or was sent in this pass
	TILE_CHANGED			// The tile differs from the reference and was not sent yet
};

static tileInfo_t **tileInfo = NULL;			// One block that holds the row pointers and behind them the tiles
static volatile LONG tileRefreshPending = 0;
static int tileCheckAll = 1;					// The capture gave no changed areas, so the next pass compares every tile

// A BitBlt() from the screen costs CPU time by its area and GDI reports no changed areas. So only one GDI capture in
// GDI_FULL_EVERY takes the whole screen, and the others take the box that changed since the whole capture before it.
#define GDI_FULL_EVERY 4
static int gdiSinceFull = GDI_FULL_EVERY;		// Captures since the last whole one, the next one is whole at GDI_FULL_EVERY
static int gdiLastWasFull = 0;					// The frame of the next pass comes from a whole GDI capture
static RECT gdiHot = { 0, 0, 0, 0 };			// What a partial capture takes, in buffer pixels. Empty when nothing changed
static RECT gdiSeen = { 0, 0, 0, 0 };			// Box of the tiles that changed since the last whole capture
static HCURSOR gdiCursorShape = NULL;			// The cursor drawn into the kept bitmap, NULL when none is
static long gdiCursorX = 0, gdiCursorY = 0;

// A scaled GDI frame is captured unscaled into this bitmap, read into gdiSourceBits and scaled from there by kvm_scale_rect()
static HBITMAP gdiSourceBitmap = NULL;
static unsigned char *gdiSourceBits = NULL;
static int gdiSourceW = 0, gdiSourceH = 0;
static kvm_scale_taps gdiTapsX, gdiTapsY;

// Frees what a scaled GDI capture keeps
static void gdi_source_free(void)
{
	// A failed capture can leave the bitmap selected, and Windows does not delete a selected bitmap
	if (gdiSourceBitmap != NULL && hCaptureDC != NULL && GetCurrentObject(hCaptureDC, OBJ_BITMAP) == gdiSourceBitmap) { SelectObject(hCaptureDC, hCapturedBitmap); }
	if (gdiSourceBitmap != NULL) { DeleteObject(gdiSourceBitmap); }
	gdiSourceBitmap = NULL;
	free(gdiSourceBits);
	gdiSourceBits = NULL;
	gdiSourceW = gdiSourceH = 0;
	kvm_scale_taps_free(&gdiTapsX);
	kvm_scale_taps_free(&gdiTapsY);
}

// The next GDI capture takes the whole screen
static void gdi_capture_reset(void)
{
	gdiSinceFull = GDI_FULL_EVERY;
	gdiLastWasFull = 0;
	SetRectEmpty(&gdiHot);
	SetRectEmpty(&gdiSeen);
	gdiCursorShape = NULL;
}

// The tiles as they were when last found changed, in the layout of the desktop buffer
static unsigned char *refFrame = NULL;
static long long refFrameSize = 0;
static int refPixelSize = 0;

// Reallocates the reference when the frame size or pixel format changed, and returns 1 then because it holds no tile anymore
static int tile_check_reference(void)
{
	long long size = (long long)adjust_screen_size(SCALED_WIDTH) * adjust_screen_size(SCALED_HEIGHT) * PIXEL_SIZE;
	if (refFrame != NULL && refFrameSize == size && refPixelSize == PIXEL_SIZE) { return 0; }
	free(refFrame);
	refFrameSize = 0;
	if ((refFrame = (unsigned char *)malloc((size_t)size)) == NULL) { return 0; }
	refFrameSize = size;
	refPixelSize = PIXEL_SIZE;
	return 1;
}

// Screen coordinates with exclusive right and bottom, marks every tile the rectangle touches for the next compare
static void tile_check_rect(int x0, int y0, int x1, int y1)
{
	if (tileInfo == NULL || x1 <= x0 || y1 <= y0) { return; }
	int c1 = (x1 - 1) / TILE_WIDTH;
	int r1 = (y1 - 1) / TILE_HEIGHT;
	if (c1 >= TILE_WIDTH_COUNT) { c1 = TILE_WIDTH_COUNT - 1; }
	if (r1 >= TILE_HEIGHT_COUNT) { r1 = TILE_HEIGHT_COUNT - 1; }
	for (int r = y0 / TILE_HEIGHT; r <= r1; r++)
	{
		for (int c = x0 / TILE_WIDTH; c <= c1; c++) { tileInfo[r][c].check = 1; }
	}
}

extern "C"
{

void tile_info_free(void)
{
	free(tileInfo);
	tileInfo = NULL;
}

// Every tile starts stale, so the next pass sends the whole screen
void tile_info_alloc(void)
{
	tile_info_free();
	gdi_capture_reset(); // Called for every display, resolution, scaling and desktop change
	TILE_WIDTH_COUNT = (SCALED_WIDTH + TILE_WIDTH - 1) / TILE_WIDTH;
	TILE_HEIGHT_COUNT = (SCALED_HEIGHT + TILE_HEIGHT - 1) / TILE_HEIGHT;

	size_t rows = (size_t)TILE_HEIGHT_COUNT * sizeof(tileInfo_t *);
	if ((tileInfo = (tileInfo_t **)malloc(rows + (size_t)TILE_HEIGHT_COUNT * TILE_WIDTH_COUNT * sizeof(tileInfo_t))) == NULL) { ILIBCRITICALEXIT(254); }
	tileInfo_t *tiles = (tileInfo_t *)((char *)tileInfo + rows);
	for (int r = 0; r < TILE_HEIGHT_COUNT; r++)
	{
		tileInfo[r] = tiles + (size_t)r * TILE_WIDTH_COUNT;
		for (int c = 0; c < TILE_WIDTH_COUNT; c++) { tileInfo[r][c].stale = 1; tileInfo[r][c].check = 0; tileInfo[r][c].flags = TILE_DONE; }
	}
}

// The input thread only sets a flag, so the table is touched by the capture thread alone
void tile_request_refresh(void)
{
	InterlockedExchange(&tileRefreshPending, 1);
}

// Called by the capture loop before it walks the tiles of a new frame. Marks the tiles that differ from the reference.
// The frame is compared in memory order, a pixel row at a time, because tile by tile is several times slower on some processors.
// Exact, a hash could miss a change. Only the parts that differ are copied, so the reference holds the frame afterwards.
// With changed areas from the capture only the tiles under them are compared, the others are unchanged in the frame.
// Returns the number of changed tiles.
int tile_start_pass(void *desktop)
{
	int all = (int)InterlockedExchange(&tileRefreshPending, 0);
	int checkAll = tileCheckAll;
	int changed = 0;
	int minRow = TILE_HEIGHT_COUNT, maxRow = -1, minCol = TILE_WIDTH_COUNT, maxCol = -1;
#ifdef KVM_ALL_TILES
	all = 1;
#endif
	if (tile_check_reference()) { all = 1; }
	if (refFrame == NULL) { all = 1; } // Without a reference every tile counts as changed, which costs data but loses nothing
	tileCheckAll = 0;

	size_t stride = (size_t)adjust_screen_size(SCALED_WIDTH) * PIXEL_SIZE;
	size_t len = (size_t)TILE_WIDTH * PIXEL_SIZE;
	for (int row = TILE_HEIGHT_COUNT - 1; row >= 0; row--) // The last tile row lies first in the bottom-up frame
	{
		size_t offset = (size_t)(adjust_screen_size(SCALED_HEIGHT) - (row + 1) * TILE_HEIGHT) * stride;
		unsigned char *cur = (unsigned char *)desktop + offset;
		tileInfo_t *tiles = tileInfo[row];
		int any = 0;

		for (int col = 0; col < TILE_WIDTH_COUNT; col++)
		{
			if (all) { tiles[col].stale = 1; }
			if (checkAll || tiles[col].stale) { tiles[col].check = 1; }
			tiles[col].flags = tiles[col].stale ? TILE_CHANGED : TILE_DONE;
			any |= tiles[col].check;
		}
		if (refFrame == NULL)
		{
			changed += TILE_WIDTH_COUNT;
			minRow = row; // The rows are walked from the last to the first
			if (maxRow < 0) { maxRow = row; }
			minCol = 0;
			maxCol = TILE_WIDTH_COUNT - 1;
			continue;
		}

		unsigned char *ref = refFrame + offset;
		for (int r = 0; any && r < TILE_HEIGHT; r++, cur += stride, ref += stride)
		{
			for (int col = 0; col < TILE_WIDTH_COUNT; col++)
			{
				if (!tiles[col].check) { continue; }
				if (!tiles[col].stale && memcmp(cur + col * len, ref + col * len, len) == 0) { continue; }
				memcpy(ref + col * len, cur + col * len, len);
				tiles[col].flags = TILE_CHANGED;
			}
		}
		for (int col = 0; col < TILE_WIDTH_COUNT; col++)
		{
			tiles[col].stale = 0;
			tiles[col].check = 0;
			if (tiles[col].flags != TILE_CHANGED) { continue; }
			changed++;
			minRow = row;
			if (maxRow < 0) { maxRow = row; }
			if (col < minCol) { minCol = col; }
			if (col > maxCol) { maxCol = col; }
		}
	}

	if (changed > 0)
	{
		RECT box = { minCol * TILE_WIDTH, minRow * TILE_HEIGHT, (maxCol + 1) * TILE_WIDTH, (maxRow + 1) * TILE_HEIGHT };
		UnionRect(&gdiSeen, &gdiSeen, &box);
	}
	// A whole GDI capture ends a round: what changed during it is what the partial captures of the next round take
	if (gdiLastWasFull)
	{
		gdiHot = gdiSeen;
		SetRectEmpty(&gdiSeen);
		gdiLastWasFull = 0;
	}
	return changed;
}

int tile_capture_is_gdi(void)
{
	return captureHoldsDxgiFrame == 0;
}

//Fetches the encoded jpeg tile at the given location. The neighboring tiles are coalesed to form a larger jpeg before returning.
void get_tile_at(void** buffer, long long *bufferSize, void *desktop, int row, int col)
{
	int x = col * TILE_WIDTH;
	int y = row * TILE_HEIGHT;
	int rightcol = col;		// Used in coalescing. Indicates the right-most column to be coalesced.
	int botrow = row;		// Used in coalescing. Indicates the bottom-most row to be coalesced.
	int captureWidth = TILE_WIDTH;
	int captureHeight = TILE_HEIGHT;

	*buffer = NULL;			// If anything fails, this will be the indication.
	*bufferSize = 0;

	// Nothing to send when the tile is unchanged or was already sent in this pass
	if (tileInfo[row][col].flags != TILE_CHANGED) return;


	// COALESCING SECTION

	// First go to the right most changed tile
	while (rightcol + 1 < TILE_WIDTH_COUNT && tileInfo[row][rightcol + 1].flags == TILE_CHANGED)
	{
		rightcol++;
		captureWidth += TILE_WIDTH;
	}

	// Now go to the bottom tiles, a row of them is added when all of its tiles have changed
	while (botrow + 1 < TILE_HEIGHT_COUNT)
	{
		int rcol = col;
		while (rcol <= rightcol && tileInfo[botrow + 1][rcol].flags == TILE_CHANGED) { rcol++; }
		if (rcol <= rightcol) { break; }
		botrow++;
		captureHeight += TILE_HEIGHT;
	}

	// One encode for the whole region, whatever its size
	calc_opt_compr_send(x, y, captureWidth, captureHeight, desktop, buffer, bufferSize);

	// The tiles of the region are done for this pass either way, and after a failed encode they are stale so the next pass sends them again
	for (int r = row; r <= botrow; r++) {
		for (int c = col; c <= rightcol; c++) {
			tileInfo[r][c].flags = TILE_DONE;
			if (*buffer == NULL) { tileInfo[r][c].stale = 1; }
		}
	}
}

// The pixels under the cursor drawn into the last DXGI frame. A frame without changes leaves the buffer as it is,
// so they are put back before the next capture.
static unsigned char *cursorSave = NULL;
static size_t cursorSaveSize = 0;
static int cursorSaveX = 0, cursorSaveY = 0, cursorSaveW = 0, cursorSaveH = 0;
static int cursorSaveBufW = 0, cursorSaveBufH = 0; // The buffer layout the rectangle was saved in
static HDC hCursorDC = NULL;
static HBITMAP hCursorBitmap = NULL;
static HGDIOBJ hCursorOldBitmap = NULL;
static unsigned char *cursorBits = NULL;
static int cursorDibW = 0, cursorDibH = 0;

// The capture buffer is a bottom-up DIB, so screen row y is buffer row (bufH - 1 - y)
static unsigned char *capture_row(int y, int bufW, int bufH)
{
	return (unsigned char *)captureBuffer + (size_t)(bufH - 1 - y) * bufW * 4;
}

static void dxgi_cursor_restore(int bufW, int bufH)
{
	// A portrait and a landscape layout have the same byte size, so the buffer is kept across a rotation or a display switch.
	// A rectangle saved in the other layout would be put back past the row ends and past the buffer, so it is dropped.
	if (bufW != cursorSaveBufW || bufH != cursorSaveBufH || cursorSaveX + cursorSaveW > bufW || cursorSaveY + cursorSaveH > bufH) { cursorSaveW = cursorSaveH = 0; }
	for (int r = 0; r < cursorSaveH; r++)
	{
		memcpy(capture_row(cursorSaveY + r, bufW, bufH) + (size_t)cursorSaveX * 4, cursorSave + (size_t)r * cursorSaveW * 4, (size_t)cursorSaveW * 4);
	}
	cursorSaveW = cursorSaveH = 0;
}

// A top-down 32 bpp DIB section of the cursor's size, kept until the size changes
static int dxgi_cursor_dib(int cw, int ch)
{
	BITMAPINFO bi;

	if (hCursorBitmap != NULL && cursorDibW == cw && cursorDibH == ch) { return 0; }
	if (hCursorDC == NULL && (hCursorDC = CreateCompatibleDC(NULL)) == NULL) { return 1; }
	if (hCursorBitmap != NULL)
	{
		SelectObject(hCursorDC, hCursorOldBitmap);
		DeleteObject(hCursorBitmap);
		hCursorBitmap = NULL;
	}
	cursorDibW = cursorDibH = 0;
	ZeroMemory(&bi, sizeof(bi));
	bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
	bi.bmiHeader.biWidth = cw;
	bi.bmiHeader.biHeight = -ch;
	bi.bmiHeader.biPlanes = 1;
	bi.bmiHeader.biBitCount = 32;
	bi.bmiHeader.biCompression = BI_RGB;
	if ((hCursorBitmap = CreateDIBSection(hCursorDC, &bi, DIB_RGB_COLORS, (void **)&cursorBits, NULL, 0)) == NULL) { return 1; }
	hCursorOldBitmap = SelectObject(hCursorDC, hCursorBitmap);
	cursorDibW = cw;
	cursorDibH = ch;
	return 0;
}

// Hotspot and size of a cursor. GetIconInfo() creates two bitmaps on every call, so the answer is kept
// until the handle changes, and for a second at most in case a handle is used again for another cursor.
static int cursor_metrics(HCURSOR cursor, int *hotX, int *hotY, int *cw, int *ch)
{
	static HCURSOR last = NULL;
	static DWORD lastAt = 0;
	static int lastHotX = 0, lastHotY = 0, lastW = 0, lastH = 0;
	DWORD now = GetTickCount();

	if (cursor == NULL) { return 1; }
	if (cursor != last || now - lastAt >= 1000)
	{
		ICONINFO ii = { 0 };
		BITMAP bm;

		last = NULL;
		if (!GetIconInfo(cursor, &ii)) { return 1; }
		if (GetObject(ii.hbmMask, sizeof(bm), &bm) == sizeof(bm))
		{
			lastHotX = (int)ii.xHotspot;
			lastHotY = (int)ii.yHotspot;
			lastW = bm.bmWidth;
			lastH = ii.hbmColor ? bm.bmHeight : (bm.bmHeight / 2); // A mask-only cursor holds the AND and XOR masks one above the other
			last = cursor;
			lastAt = now;
		}
		// GetIconInfo returns copies of the cursor bitmaps that we own
		if (ii.hbmMask != NULL) { DeleteObject(ii.hbmMask); }
		if (ii.hbmColor != NULL) { DeleteObject(ii.hbmColor); }
		if (last == NULL) { return 1; }
	}
	*hotX = lastHotX;
	*hotY = lastHotY;
	*cw = lastW;
	*ch = lastH;
	return 0;
}

// A screen distance in the picture, which a scaled session scales with it
static int cursor_scale(int v)
{
	return (int)((long long)v * SCALING_FACTOR / 1024);
}

// The size of the cursor in the picture, which keeps at least one pixel
static int cursor_size(int v)
{
	v = cursor_scale(v);
	return v < 1 ? 1 : v;
}

// Draws the cursor at (x, y) into the DXGI frame. DrawIconEx() draws on a copy of the pixels under it, so masks, alpha
// and inverting cursors such as the text cursor come out as on the screen. The covered pixels are kept for the restore.
static void dxgi_cursor_draw(int x, int y, int bufW, int bufH)
{
	CURSORINFO info = { 0 };
	int hotX, hotY, cw, ch;

	info.cbSize = sizeof(info);
	if (!GetCursorInfo(&info) || (info.flags & CURSOR_SHOWING) == 0 || cursor_metrics(info.hCursor, &hotX, &hotY, &cw, &ch) != 0) { return; }
	// (x, y) is the hotspot on the screen, the image starts that far up and left of it. A scaled picture gets a scaled cursor.
	x = cursor_scale(x - hotX);
	y = cursor_scale(y - hotY);
	cw = cursor_size(cw);
	ch = cursor_size(ch);
	int x0 = x < 0 ? 0 : x, y0 = y < 0 ? 0 : y;
	int x1 = x + cw > SCALED_WIDTH ? SCALED_WIDTH : x + cw;
	int y1 = y + ch > SCALED_HEIGHT ? SCALED_HEIGHT : y + ch;
	size_t need = (size_t)(x1 > x0 ? x1 - x0 : 0) * (y1 > y0 ? y1 - y0 : 0) * 4;

	if (need == 0 || dxgi_cursor_dib(cw, ch) != 0) { return; }
	if (need > cursorSaveSize)
	{
		unsigned char *grown = (unsigned char *)realloc(cursorSave, need);
		if (grown == NULL) { return; }
		cursorSave = grown;
		cursorSaveSize = need;
	}
	cursorSaveX = x0;
	cursorSaveY = y0;
	cursorSaveW = x1 - x0;
	cursorSaveH = y1 - y0;
	cursorSaveBufW = bufW;
	cursorSaveBufH = bufH;
	for (int r = y0; r < y1; r++)
	{
		unsigned char *row = capture_row(r, bufW, bufH) + (size_t)x0 * 4;
		memcpy(cursorSave + (size_t)(r - y0) * cursorSaveW * 4, row, (size_t)cursorSaveW * 4);
		memcpy(cursorBits + ((size_t)(r - y) * cw + (x0 - x)) * 4, row, (size_t)cursorSaveW * 4);
	}
	DrawIconEx(hCursorDC, 0, 0, info.hCursor, cw, ch, 0, NULL, DI_NORMAL);
	GdiFlush();
	for (int r = y0; r < y1; r++)
	{
		memcpy(capture_row(r, bufW, bufH) + (size_t)x0 * 4, cursorBits + ((size_t)(r - y) * cw + (x0 - x)) * 4, (size_t)cursorSaveW * 4);
	}
}

static void dxgi_cursor_free(void)
{
	if (hCursorDC != NULL)
	{
		if (hCursorBitmap != NULL) { SelectObject(hCursorDC, hCursorOldBitmap); }
		DeleteDC(hCursorDC);
		hCursorDC = NULL;
	}
	if (hCursorBitmap != NULL) { DeleteObject(hCursorBitmap); hCursorBitmap = NULL; }
	cursorBits = NULL;
	cursorDibW = cursorDibH = 0;
	free(cursorSave);
	cursorSave = NULL;
	cursorSaveSize = 0;
	cursorSaveW = cursorSaveH = 0;
}

// A scaled GDI frame: the span of the screen is captured unscaled and goes through the scaler of the DXGI path, so both
// paths give the same picture. The cursor is drawn before the scaling, so it is scaled with the picture.
static int gdi_capture_scaled(int w, int h, int spanW, int spanH, HCURSOR shape, int hotX, int hotY, long *mouseMove)
{
	long long size = (long long)w * h * 4;
	BITMAPINFO bi;

	// A bitmap in the screen's own format read with GetDIBits(), because a BitBlt() of a 16 bpp screen straight into a 32-bit DIB section is slower
	if (gdiSourceBitmap == NULL || gdiSourceW != spanW || gdiSourceH != spanH)
	{
		// Safe to delete, because get_desktop_buffer() selected hCapturedBitmap into hCaptureDC before this call
		if (gdiSourceBitmap != NULL) { DeleteObject(gdiSourceBitmap); gdiSourceBitmap = NULL; }
		free(gdiSourceBits);
		gdiSourceBits = NULL;
		gdiSourceW = gdiSourceH = 0;
		if ((gdiSourceBitmap = CreateCompatibleBitmap(hDesktopDC, spanW, spanH)) == NULL) { KVMDEBUG("CreateCompatibleBitmap() returned NULL", 0); return 1; }
		if ((gdiSourceBits = (unsigned char *)malloc((size_t)spanW * spanH * 4)) == NULL) { KVMDEBUG("malloc() failed", 0); return 1; }
		gdiSourceW = spanW;
		gdiSourceH = spanH;
	}
	if (kvm_scale_taps_build_factor(&gdiTapsX, w, SCALING_FACTOR, spanW) != 0 || kvm_scale_taps_build_factor(&gdiTapsY, h, SCALING_FACTOR, spanH) != 0) { KVMDEBUG("kvm_scale_taps_build_factor() failed", 0); return 1; }
	if (captureBufferSize != size)
	{
		free(captureBuffer);
		if ((captureBuffer = malloc((size_t)size)) == NULL) { KVMDEBUG("malloc() failed", 0); captureBufferSize = 0; return 1; }
		captureBufferSize = size;
	}

	if (SelectObject(hCaptureDC, gdiSourceBitmap) == NULL) { KVMDEBUG("SelectObject() failed", 0); return 1; }
	if (BitBlt(hCaptureDC, 0, 0, spanW, spanH, hDesktopDC, SCREEN_X, SCREEN_Y, SRCCOPY) == FALSE) { KVMDEBUG("BitBlt() returned FALSE", 0); return 1; }
	if (shape != NULL) { DrawIconEx(hCaptureDC, mouseMove[1] - hotX, mouseMove[2] - hotY, shape, 0, 0, 0, NULL, DI_NORMAL); }
	// GetDIBits() wants the bitmap out of the DC
	if (SelectObject(hCaptureDC, hCapturedBitmap) == NULL) { KVMDEBUG("SelectObject() failed", 0); return 1; }
	ZeroMemory(&bi, sizeof(bi));
	bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
	bi.bmiHeader.biWidth = spanW;
	bi.bmiHeader.biHeight = -spanH; // Top-down, so row 0 is the top of the screen
	bi.bmiHeader.biPlanes = 1;
	bi.bmiHeader.biBitCount = 32;
	bi.bmiHeader.biCompression = BI_RGB;
	if (GetDIBits(hDesktopDC, gdiSourceBitmap, 0, spanH, gdiSourceBits, &bi, DIB_RGB_COLORS) == 0) { KVMDEBUG("GetDIBits() failed", 0); return 1; }

	// The capture buffer is bottom-up like the GetDIBits() frames, so the scaler writes it from its last row with a negative stride
	kvm_scale_rect(gdiSourceBits, (ptrdiff_t)spanW * 4, (unsigned char *)captureBuffer + (size_t)(h - 1) * w * 4, -(ptrdiff_t)w * 4, 4,
		&gdiTapsX, &gdiTapsY, 0, 0, w, h);
	PIXEL_SIZE = 4;
	return 0;
}

// This function captures the entire desktop buffer to scan.
int get_desktop_buffer(void **buffer, long long *bufferSize, long* mouseMove)
{
	BITMAPINFO bmpInfo;
	int w = adjust_screen_size(SCALED_WIDTH);
	int h = adjust_screen_size(SCALED_HEIGHT);
	// The part of the screen that fills the buffer at exactly the scaling factor. The buffer is rounded up to whole tiles,
	// and with the screen rounded up on its own the ratio changed, so the picture lost its edge and the mouse was off.
	int spanW = (int)(((long long)w * 1024 + SCALING_FACTOR / 2) / SCALING_FACTOR);
	int spanH = (int)(((long long)h * 1024 + SCALING_FACTOR / 2) / SCALING_FACTOR);
	int dxgiWrote = 0;

	*buffer = NULL; // If anything fails, this will be the indication.
	*bufferSize = 0;

	// An unscaled frame has no use for what a scaled GDI capture keeps, which is about the size of two unscaled frames
	if (SCALING_FACTOR == 1024 && gdiSourceBitmap != NULL) { gdi_source_free(); }

	// DXGI frames carry no cursor, so dxgi_cursor_draw() adds it when it has to be drawn in
	if (!dxgi_capture_unsupported())
	{
		long long size = (long long)w * h * 4;
		if (captureBufferSize != size)
		{
			free(captureBuffer);
			dxgiWrote = 1;
			captureHoldsDxgiFrame = 0;
			cursorSaveW = cursorSaveH = 0;
			if ((captureBuffer = calloc(1, (size_t)size)) == NULL) { captureBufferSize = 0; return 1; }
			captureBufferSize = size;
		}
		const RECT *rects;
		int rectCount;

		// The restore puts back what was under the old cursor, so those tiles changed too
		tile_check_rect(cursorSaveX, cursorSaveY, cursorSaveX + cursorSaveW, cursorSaveY + cursorSaveH);
		dxgi_cursor_restore(w, h);
		// The span is the source size of a scaled GDI capture too, so a GDI frame and a DXGI frame show the same picture
		if (dxgi_capture_frame(SCREEN_X, SCREEN_Y, SCREEN_WIDTH, SCREEN_HEIGHT, spanW, spanH, SCALING_FACTOR, (unsigned char *)captureBuffer, w, h, captureHoldsDxgiFrame, &rects, &rectCount) == 0)
		{
			if (rectCount < 0) { tileCheckAll = 1; }
			for (int i = 0; i < rectCount; i++) { tile_check_rect(rects[i].left, rects[i].top, rects[i].right, rects[i].bottom); }
			captureHoldsDxgiFrame = 1;
			if (mouseMove[0] != 0)
			{
				dxgi_cursor_draw(mouseMove[1], mouseMove[2], w, h);
				tile_check_rect(cursorSaveX, cursorSaveY, cursorSaveX + cursorSaveW, cursorSaveY + cursorSaveH);
			}
			PIXEL_SIZE = 4;
			*buffer = captureBuffer;
			*bufferSize = captureBufferSize;
			return 0;
		}
	}
	// After a DXGI frame, or a failed one that got as far as writing, the buffer no longer holds what the kept bitmap holds
	if (!dxgi_capture_unsupported() && dxgi_capture_wrote()) { dxgiWrote = 1; }
	if (captureHoldsDxgiFrame || dxgiWrote) { gdi_capture_reset(); }
	captureHoldsDxgiFrame = 0;
	cursorSaveW = cursorSaveH = 0;

	if (hDesktopDC) ReleaseDC(NULL, hDesktopDC);
	if ((hDesktopDC = GetDC(NULL)) == NULL) { KVMDEBUG("GetDC(NULL) returned NULL", 0); return 1; } // We need to do this incase the current desktop changes.

	// Recreated only when the size changes, it used to be a new bitmap every frame
	if (hCapturedBitmap == NULL || capturedWidth != w || capturedHeight != h)
	{
		if (hCapturedBitmap) DeleteObject(hCapturedBitmap);
		if ((hCapturedBitmap = CreateCompatibleBitmap(hDesktopDC, w, h)) == NULL)
		{
			KVMDEBUG("CreateCompatibleBitmap() returned NULL", 0);
			capturedWidth = capturedHeight = 0;
			return 1;
		}
		capturedWidth = w;
		capturedHeight = h;
		gdi_capture_reset();
	}

	if (SelectObject(hCaptureDC, hCapturedBitmap) == NULL) { KVMDEBUG("SelectObject() failed", 0); return(1); }

	// Looked up before the capture, because a partial capture is only right while the drawn cursor stays as it is
	CURSORINFO info = { 0 };
	HCURSOR shape = NULL;
	int hotX = 0, hotY = 0, cw = 0, ch = 0;
	info.cbSize = sizeof(info);
	if (mouseMove[0] != 0 && GetCursorInfo(&info) && (info.flags & CURSOR_SHOWING) != 0 && cursor_metrics(info.hCursor, &hotX, &hotY, &cw, &ch) == 0) { shape = info.hCursor; }
	int cursorSame = (shape == gdiCursorShape && (shape == NULL || (mouseMove[1] == gdiCursorX && mouseMove[2] == gdiCursorY)));
	long long hotArea = (long long)(gdiHot.right - gdiHot.left) * (gdiHot.bottom - gdiHot.top);

	// A box over half the screen saves too little, and a pending refresh sends every tile, so both take the whole screen
	if (SCALING_FACTOR == 1024 && gdiSinceFull < GDI_FULL_EVERY && cursorSame && tileRefreshPending == 0 && !IsRectEmpty(&gdiHot) && hotArea * 2 < (long long)w * h
		&& PIXEL_SIZE == 4 && captureBuffer != NULL && captureBufferSize == (long long)w * h * 4)
	{
		RECT r = gdiHot;
		int first = h - r.bottom; // Row 0 of the bottom-up frame is the last one on the screen

		gdiSinceFull++;
		if (BitBlt(hCaptureDC, r.left, r.top, r.right - r.left, r.bottom - r.top, hDesktopDC, SCREEN_X + r.left, SCREEN_Y + r.top, SRCCOPY) == FALSE)
		{
			KVMDEBUG("BitBlt() returned FALSE", 0);
			gdi_capture_reset();
			return 1;
		}
		if (shape != NULL)
		{
			// Only inside the box, because outside it the cursor is still in the bitmap and a second draw would blend it twice
			int saved = SaveDC(hCaptureDC);
			IntersectClipRect(hCaptureDC, r.left, r.top, r.right, r.bottom);
			DrawIconEx(hCaptureDC, mouseMove[1] - hotX, mouseMove[2] - hotY, shape, 0, 0, 0, NULL, DI_NORMAL);
			RestoreDC(hCaptureDC, saved);
		}

		// GetDIBits() reads whole rows, so the rows of the box are read over the full width
		ZeroMemory(&bmpInfo, sizeof(BITMAPINFO));
		bmpInfo.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
		bmpInfo.bmiHeader.biWidth = w;
		bmpInfo.bmiHeader.biHeight = h;
		bmpInfo.bmiHeader.biPlanes = 1;
		bmpInfo.bmiHeader.biBitCount = 32;
		bmpInfo.bmiHeader.biCompression = BI_RGB;
		if (GetDIBits(hDesktopDC, hCapturedBitmap, first, r.bottom - r.top, (char *)captureBuffer + (size_t)first * w * 4, &bmpInfo, DIB_RGB_COLORS) == 0)
		{
			KVMDEBUG("GetDIBits() failed", 0);
			gdi_capture_reset();
			return 1;
		}
		tile_check_rect(r.left, r.top, r.right, r.bottom);
		*buffer = captureBuffer;
		*bufferSize = captureBufferSize;
		return 0;
	}

	gdiSinceFull = GDI_FULL_EVERY; // So a failed capture is followed by a whole one
	tileCheckAll = 1; // A whole GDI capture gives no changed areas
	if (SCALING_FACTOR == 1024)
	{
		if (BitBlt(hCaptureDC, 0, 0, adjust_screen_size(SCREEN_WIDTH), adjust_screen_size(SCREEN_HEIGHT), hDesktopDC, SCREEN_X, SCREEN_Y, SRCCOPY) == FALSE)
		{
			KVMDEBUG("BitBlt() returned FALSE", 0);
			return 1; // If the copy fails, error out.
		}
	}
	else
	{
		// The kept bitmap does not hold this frame, so gdiSinceFull stays at GDI_FULL_EVERY and no partial capture follows
		gdiCursorShape = NULL;
		if (gdi_capture_scaled(w, h, spanW, spanH, shape, hotX, hotY, mouseMove) != 0) { return 1; }
		gdiLastWasFull = 1;
		*buffer = captureBuffer;
		*bufferSize = captureBufferSize;
		return 0;
	}

	// DrawIconEx() applies the cursor's masks and alpha to the captured pixels, as Windows does on the screen
	if (shape != NULL) { DrawIconEx(hCaptureDC, mouseMove[1] - hotX, mouseMove[2] - hotY, shape, 0, 0, 0, NULL, DI_NORMAL); }

	ZeroMemory(&bmpInfo, sizeof(BITMAPINFO));
	bmpInfo.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);

	// Populates some fields in the bmpInfo struct based on the properties of the bitmap.
	if (GetDIBits(hDesktopDC, hCapturedBitmap, 0, 0, NULL, &bmpInfo, DIB_RGB_COLORS) == 0)
	{
		KVMDEBUG("GetDIBits() failed", 0);
		ILibCriticalLog(NULL, __FILE__, __LINE__, 252, GetLastError());
		return(1);
	}

	// Screens below 24 bits are captured as 32-bit BGRX, so their tiles go through libjpeg instead of GDI+.
	// GetDIBits() converts the pixels, the screen itself keeps its depth.
	if (bmpInfo.bmiHeader.biBitCount < 24)
	{
		bmpInfo.bmiHeader.biBitCount = 32;
		bmpInfo.bmiHeader.biClrUsed = 0;
		bmpInfo.bmiHeader.biSizeImage = 0;
	}

	if (bmpInfo.bmiHeader.biSizeImage <= 0)
	{
		bmpInfo.bmiHeader.biSizeImage = bmpInfo.bmiHeader.biWidth * abs(bmpInfo.bmiHeader.biHeight) * ((bmpInfo.bmiHeader.biBitCount + 7) / 8);
	}

	PIXEL_SIZE = bmpInfo.bmiHeader.biBitCount / 8;

	// Kept across frames, it used to be a malloc and free per frame
	if (captureBufferSize != (long long)bmpInfo.bmiHeader.biSizeImage)
	{
		free(captureBuffer);
		if ((captureBuffer = malloc((size_t)bmpInfo.bmiHeader.biSizeImage)) == NULL) { KVMDEBUG("malloc() failed", 0); captureBufferSize = 0; return 1; }
		captureBufferSize = bmpInfo.bmiHeader.biSizeImage;
	}

	bmpInfo.bmiHeader.biCompression = BI_RGB;
	if (GetDIBits(hDesktopDC, hCapturedBitmap, 0, bmpInfo.bmiHeader.biHeight, captureBuffer, &bmpInfo, DIB_RGB_COLORS) == 0) { KVMDEBUG("GetDIBits() failed", 0); return(1); }

	// The bitmap and the buffer hold the same whole frame now, so the next captures can be partial
	gdiSinceFull = 1;
	gdiLastWasFull = 1;
	gdiCursorShape = shape;
	gdiCursorX = mouseMove[1];
	gdiCursorY = mouseMove[2];

	*buffer = captureBuffer;
	*bufferSize = captureBufferSize;
	return 0;
}

// Creates a BITMAPINFO object with required width and height
BITMAPINFO get_bmp_info(int width, int height)
{
	BITMAPINFO bmpInfo;

	ZeroMemory(&bmpInfo, sizeof(BITMAPINFO));
	bmpInfo.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
	bmpInfo.bmiHeader.biBitCount = (WORD)(PIXEL_SIZE * 8);
	bmpInfo.bmiHeader.biSize = 40;
	bmpInfo.bmiHeader.biHeight = height;
	bmpInfo.bmiHeader.biWidth = width;
	bmpInfo.bmiHeader.biSizeImage = height * width * PIXEL_SIZE;
	bmpInfo.bmiHeader.biPlanes = 1;

	return bmpInfo;
}

short initialize_gdiplus()
{
	GdiplusStartup(&gdiplusToken, &gdiplusStartupInput, NULL);

	TILE_WIDTH = 32;
	TILE_HEIGHT = 32;
	FRAME_RATE_TIMER = 50;
	SCALING_FACTOR = 1024;
	SCALING_FACTOR_NEW = 1024;

	SCALED_WIDTH = SCREEN_WIDTH = GetSystemMetrics(SM_CXSCREEN);
	SCALED_HEIGHT = SCREEN_HEIGHT = GetSystemMetrics(SM_CYSCREEN);

	if ((hDesktopDC = GetDC(NULL)) == NULL) { KVMDEBUG("GetDC() failed", 0); return 0; }
	if ((hCaptureDC = CreateCompatibleDC(hDesktopDC)) == NULL) { KVMDEBUG("CreateCompatibleDC() failed", 0); return 0; }
	if ((hCapturedBitmap = CreateCompatibleBitmap(hDesktopDC, SCALED_WIDTH, SCALED_HEIGHT)) == NULL) { KVMDEBUG("CreateCompatibleBitmap() failed", 0); return 0; }
	if (SelectObject(hCaptureDC, hCapturedBitmap) == NULL) { KVMDEBUG("SelectObject() failed", 0); }
	
	// Find encoder and setup encoder parameters
	encoderClsidType = 0; // Looked up by the first GDI+ encode, the viewer's type may already be set
	encParam.Count = 1;
	encParam.Parameter[0].Guid = EncoderQuality;
	encParam.Parameter[0].Type = EncoderParameterValueTypeLong;
	encParam.Parameter[0].NumberOfValues = 1;
	encParam.Parameter[0].Value = &encCompression;

	return 1;
}

void teardown_gdiplus()
{
	if (tilebuffer) free(tilebuffer);
	tilebuffersize = 0;
	tilebuffer = NULL;
	free(refFrame);
	refFrame = NULL;
	refFrameSize = 0;
	tile_jpeg_free();
	GdiplusShutdown(gdiplusToken);
	DeleteDC(hCaptureDC);
	hCaptureDC = NULL;
	DeleteObject(hCapturedBitmap);
	hCapturedBitmap = NULL;
	capturedWidth = capturedHeight = 0;
	gdi_source_free();
	if (hDesktopDC) ReleaseDC(NULL, hDesktopDC);
	hDesktopDC = NULL;
	dxgi_capture_release();
	dxgi_cursor_free();
	free(captureBuffer);
	captureBuffer = NULL;
	captureBufferSize = 0;
	captureHoldsDxgiFrame = 0;
}

void set_tile_compression(int type, int level)
{
	encCompression = level;
	if (encCompression < 1) { encCompression = 1; } // Guard against bad values.
	if (encCompression > 90) { encCompression = 90; }
	KVMDEBUG("set_tile_compression() type", type);
	KVMDEBUG("set_tile_compression() level", level);

	// Only the type is stored here, GDI+ may not be started yet and encoderClsid belongs to the KVM thread
	if (type >= 1 && type <= 3) { tileEncoderType = type; }
}

}

#endif
