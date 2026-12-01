/*   
Copyright 2010 - 2011 Intel Corporation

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

#include "linux_tile.h"
#include "meshcore/KVM/kvm_scale.h"
#include "meshcore/meshdefines.h"
#include "microstack/ILibParsers.h"

extern int SCREEN_WIDTH;
extern int SCREEN_HEIGHT;
extern int TILE_WIDTH;
extern int TILE_HEIGHT;
extern int TILE_WIDTH_COUNT;
extern int TILE_HEIGHT_COUNT;
extern int SCALING_FACTOR;
extern int SCALED_WIDTH;
extern int SCALED_HEIGHT;
extern struct tileInfo_t **g_tileInfo;

int COMPRESSION_QUALITY = 50;

static unsigned char *refFrame = NULL;
static int refWidth = 0;
static int refHeight = 0;
static int refBytesPerPixel = 0;
static int tileRefreshPending = 1;

// The scaled copy of the captured frame, kept between frames so only changed parts are scaled again
static unsigned char *scaledFrame = NULL;
static size_t scaledFrameSize = 0;
static unsigned char *scaledChanged = NULL;	// The change hint of the scaled frame, one byte per tile of the size that is sent
static size_t scaledChangedSize = 0;
static kvm_scale_taps scaledTapsX, scaledTapsY;
static int scaledSourceWidth = 0, scaledSourceHeight = 0, scaledBytesPerPixel = 0;
// A copy of the capture the scaled frame was made from, kept from the first frame that comes without a change hint.
// Such a frame is compared with it, so only what changed is scaled again.
static unsigned char *scaledSource = NULL;
static size_t scaledSourceSize = 0;
static unsigned char *scaledSourceChanged = NULL;	// One byte per tile of the captured size
static size_t scaledSourceChangedSize = 0;
static int scaledSourceValid = 0;

/******************************************************************************
 * EXTERNAL FUNCTIONS
 ******************************************************************************/

// Adjusts the screen size(width or height) to be exactly divisible by TILE_WIDTH
int adjust_screen_size(int pixles)
{
	int extra = pixles % TILE_WIDTH; //Assuming tile width and height will remain the same.

	if (extra != 0) { return pixles + TILE_WIDTH - extra; }

	return pixles;
}

void tile_info_free(void)
{
	free(g_tileInfo);
	g_tileInfo = NULL;
	free(refFrame);
	refFrame = NULL;
	refWidth = refHeight = refBytesPerPixel = 0;
	free(scaledFrame);
	scaledFrame = NULL;
	scaledFrameSize = 0;
	free(scaledChanged);
	scaledChanged = NULL;
	scaledChangedSize = 0;
	kvm_scale_taps_free(&scaledTapsX);
	kvm_scale_taps_free(&scaledTapsY);
	scaledSourceWidth = scaledSourceHeight = scaledBytesPerPixel = 0;
	free(scaledSource);
	scaledSource = NULL;
	scaledSourceSize = 0;
	free(scaledSourceChanged);
	scaledSourceChanged = NULL;
	scaledSourceChangedSize = 0;
	scaledSourceValid = 0;
}

// One block for the row pointers and the tiles. Every tile starts stale, so the next pass sends the whole screen.
void tile_info_alloc(void)
{
	int r, c;
	size_t rows = (size_t)TILE_HEIGHT_COUNT * sizeof(struct tileInfo_t *);
	struct tileInfo_t *tiles;

	free(g_tileInfo);
	if ((g_tileInfo = (struct tileInfo_t **)malloc(rows + (size_t)TILE_HEIGHT_COUNT * TILE_WIDTH_COUNT * sizeof(struct tileInfo_t))) == NULL) { ILIBCRITICALEXIT(254); }
	tiles = (struct tileInfo_t *)((char *)g_tileInfo + rows);
	for (r = 0; r < TILE_HEIGHT_COUNT; r++)
	{
		g_tileInfo[r] = tiles + (size_t)r * TILE_WIDTH_COUNT;
		for (c = 0; c < TILE_WIDTH_COUNT; c++) { g_tileInfo[r][c].stale = 1; g_tileInfo[r][c].flag = TILE_DONE; }
	}
}

// Input is read in the frame loop thread, on X11 and on DRM, so a plain flag is enough
void tile_request_refresh(void)
{
	tileRefreshPending = 1;
}

// True when the next pass must run although nothing changed on the screen: a refresh was asked for, or a tile still has to be sent
int tile_pass_needed(void)
{
	int r, c;
	if (tileRefreshPending || g_tileInfo == NULL) { return 1; }
	for (r = 0; r < TILE_HEIGHT_COUNT; r++) { for (c = 0; c < TILE_WIDTH_COUNT; c++) { if (g_tileInfo[r][c].stale) { return 1; } } }
	return 0;
}

void tile_frame_from_rgb24(struct tileFrame_t *frame, const unsigned char *pixels, ptrdiff_t stride, int width, int height)
{
	frame->pixels = pixels;
	frame->stride = stride;
	frame->bytesPerPixel = 3;
	frame->width = width;
	frame->height = height;
	frame->format = JCS_RGB;
	frame->changed = NULL;
}

// Describes a 32 bpp capture with 8 bit channels, so it is compared and encoded without the RGB24 copy of getScreenBuffer().
// Returns 0 for every other layout, and when jpeglib.h is not libjpeg-turbo's, which has no 4 byte pixel formats.
int tile_frame_from_ximage(struct tileFrame_t *frame, XImage *image)
{
#ifdef JCS_EXTENSIONS
	int lsb = (image->byte_order == LSBFirst);

	if (image->bits_per_pixel != 32 || image->green_mask != 0xFF00) { return 0; }
	if (image->red_mask == 0xFF0000 && image->blue_mask == 0xFF) { frame->format = lsb ? JCS_EXT_BGRX : JCS_EXT_XRGB; }
	else if (image->red_mask == 0xFF && image->blue_mask == 0xFF0000) { frame->format = lsb ? JCS_EXT_RGBX : JCS_EXT_XBGR; }
	else { return 0; }

	frame->pixels = (const unsigned char *)image->data;
	frame->stride = (ptrdiff_t)image->bytes_per_line;
	frame->bytesPerPixel = 4;
	frame->width = image->width;
	frame->height = image->height;
	frame->changed = NULL;
	return 1;
#else
	return 0;
#endif
}

// Marks the tiles that differ from the reference frame, and copies the parts that differ, so the reference holds the frame afterwards.
// Compared a pixel row at a time in memory order because tile by tile measured 6.2 against 1.05 ms per 1080p frame on a Cortex-A76.
// Exact, where the hash it replaces could miss a change.
// Compares two runs of 4 byte pixels without the byte at unusedByte, which holds no colour
static int tile_colours_equal(const unsigned char *a, const unsigned char *b, size_t n, int unusedByte)
{
	size_t i;
	for (i = 0; i + 4 <= n; i += 4)
	{
		if ((unusedByte != 0 && a[i] != b[i]) || (unusedByte != 1 && a[i + 1] != b[i + 1]) ||
			(unusedByte != 2 && a[i + 2] != b[i + 2]) || (unusedByte != 3 && a[i + 3] != b[i + 3])) { return 0; }
	}
	return 1;
}

// Copies the tiles of the capture into scaledSource: all of them, or those marked in hint
static void tile_scale_copy_source(const struct tileFrame_t *frame, const unsigned char *hint, int srcCols, int srcRows)
{
	size_t bpp = (size_t)frame->bytesPerPixel, rowLen = (size_t)frame->width * bpp, len = (size_t)TILE_WIDTH * bpp;
	size_t lastLen = rowLen - (size_t)(srcCols - 1) * len;
	int row, col, r, rows;

	for (row = 0; row < srcRows; row++)
	{
		const unsigned char *cur = frame->pixels + (ptrdiff_t)row * TILE_HEIGHT * frame->stride;
		unsigned char *copy = scaledSource + (size_t)row * TILE_HEIGHT * rowLen;
		rows = frame->height - row * TILE_HEIGHT;
		if (rows > TILE_HEIGHT) { rows = TILE_HEIGHT; }
		for (r = 0; r < rows; r++, cur += frame->stride, copy += rowLen)
		{
			if (hint == NULL) { memcpy(copy, cur, rowLen); continue; }
			for (col = 0; col < srcCols; col++)
			{
				if (hint[(size_t)row * (size_t)srcCols + (size_t)col]) { memcpy(copy + col * len, cur + col * len, (col == srcCols - 1) ? lastLen : len); }
			}
		}
	}
}

// Marks in scaledSourceChanged the tiles of the capture that differ from scaledSource, and copies those, so the copy holds the capture afterwards
static void tile_scale_compare_source(const struct tileFrame_t *frame, int srcCols, int srcRows)
{
	size_t bpp = (size_t)frame->bytesPerPixel, rowLen = (size_t)frame->width * bpp, len = (size_t)TILE_WIDTH * bpp;
	size_t lastLen = rowLen - (size_t)(srcCols - 1) * len;
	int row, col, r, rows;

	memset(scaledSourceChanged, 0, (size_t)srcCols * (size_t)srcRows);
	for (row = 0; row < srcRows; row++)
	{
		const unsigned char *cur = frame->pixels + (ptrdiff_t)row * TILE_HEIGHT * frame->stride;
		unsigned char *copy = scaledSource + (size_t)row * TILE_HEIGHT * rowLen;
		unsigned char *hint = scaledSourceChanged + (size_t)row * (size_t)srcCols;
		rows = frame->height - row * TILE_HEIGHT;
		if (rows > TILE_HEIGHT) { rows = TILE_HEIGHT; }
		for (r = 0; r < rows; r++, cur += frame->stride, copy += rowLen)
		{
			for (col = 0; col < srcCols; col++)
			{
				size_t n = (col == srcCols - 1) ? lastLen : len;
				if (memcmp(cur + col * len, copy + col * len, n) == 0) { continue; }
				memcpy(copy + col * len, cur + col * len, n);
				hint[col] = 1;
			}
		}
	}
}

// Replaces a captured frame by its copy in the size that is sent, when the viewer's scaling is below 100%. At 100% the frame is left as it is.
// Only the scaled tiles that a changed tile of the capture takes part in are made again. Without a change hint the capture is compared with a kept copy.
// Returns 0, or -1 when the memory for the scaled frame could not be had, and the frame is then left as it is.
int tile_scale_frame(struct tileFrame_t *frame)
{
	int bpp = frame->bytesPerPixel, dw = SCALED_WIDTH, dh = SCALED_HEIGHT, whole, row, col, srcCols, srcRows;
	size_t need, sourceNeed, sourceTiles, tiles = (size_t)TILE_WIDTH_COUNT * (size_t)TILE_HEIGHT_COUNT;
	const unsigned char *hint = frame->changed;

	// A frame the tile code would not take either is passed on as it is, and only a failed allocation counts as a failure
	if (SCALING_FACTOR >= 1024 || frame->pixels == NULL || frame->width <= 0 || frame->height <= 0 || dw <= 0 || dh <= 0 || tiles == 0 || (bpp != 3 && bpp != 4)) { return 0; }

	// The lists are made again when the scaling or the captured size changed
	if (kvm_scale_taps_build(&scaledTapsX, kvm_scale_span(dw, SCALING_FACTOR, frame->width), dw) != 0 ||
		kvm_scale_taps_build(&scaledTapsY, kvm_scale_span(dh, SCALING_FACTOR, frame->height), dh) != 0) { return -1; }

	need = (size_t)dw * (size_t)dh * (size_t)bpp;
	whole = (scaledFrame == NULL || scaledFrameSize != need || scaledChanged == NULL || scaledChangedSize != tiles ||
		scaledSourceWidth != frame->width || scaledSourceHeight != frame->height || scaledBytesPerPixel != bpp);
	if (scaledFrame == NULL || scaledFrameSize != need)
	{
		free(scaledFrame);
		scaledFrame = (unsigned char *)malloc(need);
		scaledFrameSize = (scaledFrame != NULL) ? need : 0;
	}
	if (scaledChanged == NULL || scaledChangedSize != tiles)
	{
		free(scaledChanged);
		scaledChanged = (unsigned char *)malloc(tiles);
		scaledChangedSize = (scaledChanged != NULL) ? tiles : 0;
	}
	if (scaledFrame == NULL || scaledChanged == NULL) { return -1; }
	scaledSourceWidth = frame->width;
	scaledSourceHeight = frame->height;
	scaledBytesPerPixel = bpp;

	srcCols = (frame->width + TILE_WIDTH - 1) / TILE_WIDTH;
	srcRows = (frame->height + TILE_HEIGHT - 1) / TILE_HEIGHT;
	sourceNeed = (size_t)frame->width * (size_t)frame->height * (size_t)bpp;
	sourceTiles = (size_t)srcCols * (size_t)srcRows;
	if (scaledSourceSize != sourceNeed || scaledSourceChangedSize != sourceTiles) { scaledSourceValid = 0; }
	if (hint == NULL)
	{
		// The capture gave no hint, so from the second such frame on the hint comes from the compare with the kept copy
		if (scaledSourceSize != sourceNeed)
		{
			free(scaledSource);
			scaledSource = (unsigned char *)malloc(sourceNeed);
			scaledSourceSize = (scaledSource != NULL) ? sourceNeed : 0;
		}
		if (scaledSourceChangedSize != sourceTiles)
		{
			free(scaledSourceChanged);
			scaledSourceChanged = (unsigned char *)malloc(sourceTiles);
			scaledSourceChangedSize = (scaledSourceChanged != NULL) ? sourceTiles : 0;
		}
		if (scaledSource == NULL || scaledSourceChanged == NULL)
		{
			// Without the copy every such frame is scaled whole, which costs time but shows the right picture
			scaledSourceValid = 0;
			whole = 1;
		}
		else if (scaledSourceValid && !whole)
		{
			tile_scale_compare_source(frame, srcCols, srcRows);
			hint = scaledSourceChanged;
		}
		else
		{
			tile_scale_copy_source(frame, NULL, srcCols, srcRows);
			scaledSourceValid = 1;
			whole = 1;
		}
	}
	else if (scaledSourceValid)
	{
		// Kept in step on frames with a hint too, so a later frame without one is compared with what the scaled frame shows
		tile_scale_copy_source(frame, hint, srcCols, srcRows);
	}

	if (whole)
	{
		kvm_scale_rect(frame->pixels, frame->stride, scaledFrame, (ptrdiff_t)dw * bpp, bpp, &scaledTapsX, &scaledTapsY, 0, 0, dw, dh);
	}
	else
	{
		memset(scaledChanged, 0, tiles);
		for (row = 0; row < srcRows; row++)
		{
			const unsigned char *rowHint = hint + (size_t)row * (size_t)srcCols;
			int y0, y1, x0, x1, r;
			kvm_scale_range(&scaledTapsY, row * TILE_HEIGHT, (row + 1) * TILE_HEIGHT, &y0, &y1);
			if (y0 >= y1) { continue; }
			for (col = 0; col < srcCols; col++)
			{
				if (!rowHint[col]) { continue; }
				kvm_scale_range(&scaledTapsX, col * TILE_WIDTH, (col + 1) * TILE_WIDTH, &x0, &x1);
				if (x0 >= x1) { continue; }
				for (r = y0 / TILE_HEIGHT; r <= (y1 - 1) / TILE_HEIGHT; r++)
				{
					memset(scaledChanged + (size_t)r * (size_t)TILE_WIDTH_COUNT + (size_t)(x0 / TILE_WIDTH), 1, (size_t)((x1 - 1) / TILE_WIDTH - x0 / TILE_WIDTH + 1));
				}
			}
		}
		// Each marked scaled tile is made once, whatever number of captured tiles marked it.
		// Marked tiles next to each other in a row are made in one call, because a call per tile adds up the same source rows again for every tile.
		for (row = 0; row < TILE_HEIGHT_COUNT; row++)
		{
			const unsigned char *rowChanged = scaledChanged + (size_t)row * (size_t)TILE_WIDTH_COUNT;
			int y0 = row * TILE_HEIGHT, y1 = (y0 + TILE_HEIGHT > dh) ? dh : y0 + TILE_HEIGHT;
			for (col = 0; col < TILE_WIDTH_COUNT; col++)
			{
				int end = col, x0 = col * TILE_WIDTH, x1;
				if (!rowChanged[col]) { continue; }
				while (end + 1 < TILE_WIDTH_COUNT && rowChanged[end + 1]) { end++; }
				x1 = ((end + 1) * TILE_WIDTH > dw) ? dw : (end + 1) * TILE_WIDTH;
				if (x0 < x1) { kvm_scale_rect(frame->pixels, frame->stride, scaledFrame, (ptrdiff_t)dw * bpp, bpp, &scaledTapsX, &scaledTapsY, x0, y0, x1, y1); }
				col = end;
			}
		}
	}

	frame->pixels = scaledFrame;
	frame->stride = (ptrdiff_t)dw * bpp;
	frame->width = dw;
	frame->height = dh;
	frame->changed = whole ? NULL : scaledChanged;
	return 0;
}

void tile_start_pass(const struct tileFrame_t *frame)
{
	int all = tileRefreshPending;
	size_t bpp = (size_t)frame->bytesPerPixel;
	// The reference is as wide and high as the tile grid, so a rectangle on the right or bottom edge can be sent as whole tiles
	size_t refStride = (size_t)TILE_WIDTH_COUNT * (size_t)TILE_WIDTH * bpp;
	size_t len = (size_t)TILE_WIDTH * bpp;
	size_t lastLen = (size_t)frame->width * bpp - (size_t)(TILE_WIDTH_COUNT - 1) * len;
	int row, col, r, rows;
	// The byte of a 4 byte pixel that holds no colour. A change there alone, which some X servers and compositors make, is no change of the picture.
	int unusedByte = -1, colourSame;

	if (frame->bytesPerPixel == 4)
	{
#ifdef JCS_EXTENSIONS
		unusedByte = (frame->format == JCS_EXT_XRGB || frame->format == JCS_EXT_XBGR) ? 0 : 3;
#else
		unusedByte = 3;
#endif
	}

	// A frame that does not match the tile grid sends nothing now, and the whole screen once it does
	if (frame->pixels == NULL || frame->width <= 0 || frame->height <= 0 ||
		(frame->width + TILE_WIDTH - 1) / TILE_WIDTH != TILE_WIDTH_COUNT || (frame->height + TILE_HEIGHT - 1) / TILE_HEIGHT != TILE_HEIGHT_COUNT)
	{
		tileRefreshPending = 1;
		return;
	}

	tileRefreshPending = 0;
#ifdef KVM_ALL_TILES
	all = 1;
#endif
	if (refFrame == NULL || refWidth != frame->width || refHeight != frame->height || refBytesPerPixel != frame->bytesPerPixel)
	{
		free(refFrame);
		// Zeroed, because the part beyond the frame edge is never written and is sent as black
		refFrame = (unsigned char *)calloc((size_t)TILE_HEIGHT_COUNT * (size_t)TILE_HEIGHT, refStride);
		refWidth = frame->width;
		refHeight = frame->height;
		refBytesPerPixel = frame->bytesPerPixel;
		all = 1;
	}

	for (row = 0; row < TILE_HEIGHT_COUNT; row++)
	{
		struct tileInfo_t *tiles = g_tileInfo[row];
		const unsigned char *cur = frame->pixels + (ptrdiff_t)row * TILE_HEIGHT * frame->stride;
		const unsigned char *hint = (frame->changed != NULL) ? frame->changed + (size_t)row * TILE_WIDTH_COUNT : NULL;
		unsigned char *ref;
		int work = (hint == NULL);

		for (col = 0; col < TILE_WIDTH_COUNT; col++)
		{
			if (all) { tiles[col].stale = 1; }
			tiles[col].flag = tiles[col].stale ? TILE_CHANGED : TILE_DONE;
			if (tiles[col].stale || (hint != NULL && hint[col])) { work = 1; }
		}
		if (refFrame == NULL) { continue; } // Without a reference every tile stays stale and is sent, which costs data but loses nothing
		if (!work) { continue; } // The capture found no change in this tile row and no tile of it is stale

		ref = refFrame + (size_t)row * TILE_HEIGHT * refStride;
		rows = frame->height - row * TILE_HEIGHT;
		if (rows > TILE_HEIGHT) { rows = TILE_HEIGHT; }

		for (r = 0; r < rows; r++, cur += frame->stride, ref += refStride)
		{
			for (col = 0; col < TILE_WIDTH_COUNT; col++)
			{
				// The last tile of a row ends at the frame edge
				size_t n = (col == TILE_WIDTH_COUNT - 1) ? lastLen : len;
				if (!tiles[col].stale && ((hint != NULL && !hint[col]) || memcmp(cur + col * len, ref + col * len, n) == 0)) { continue; }
				colourSame = (!tiles[col].stale && unusedByte >= 0 && tile_colours_equal(cur + col * len, ref + col * len, n, unusedByte));
				// Copied also when only the unused byte changed, so the next frame finds the row equal with the plain compare again
				memcpy(ref + col * len, cur + col * len, n);
				if (colourSame) { continue; }
				tiles[col].flag = TILE_CHANGED;
			}
		}
		for (col = 0; col < TILE_WIDTH_COUNT; col++) { tiles[col].stale = 0; }
	}
}

//Fetches the encoded jpeg tile at the given location. The neighboring changed tiles are coalesced to form a larger jpeg before returning.
// *buffer is the packet inside the encoder's buffer. It holds until the next call and the caller does not free it.
int getTileAt(int x, int y, void** buffer, long long *bufferSize, const struct tileFrame_t *frame, int row, int col)
{
	int rcol, r, c;
	int rightcol = col; //Used in coalescing. Indicates the rightmost column to be coalesced.
	int botrow = row; //Used in coalescing. Indicates the bottom most row to be coalesced.
	int captureWidth = TILE_WIDTH;
	int captureHeight = TILE_HEIGHT;
	unsigned char *tileJpeg;
	int tileJpegLength = 0;
	// At half size and below the text is too small for the colour detail to matter, and 4:2:0 encodes in less time
	int chroma420 = (SCALING_FACTOR <= 512);

	*buffer = NULL; // If anything fails, this will be the indication.
	*bufferSize = 0;

	if (g_tileInfo[row][col].flag != TILE_CHANGED) { return 0; }

	// First go to the right most changed tile
	while (rightcol + 1 < TILE_WIDTH_COUNT && g_tileInfo[row][rightcol + 1].flag == TILE_CHANGED)
	{
		rightcol++;
		captureWidth += TILE_WIDTH;
	}

	// Now go to the bottom tiles, a row of them is added when all of its tiles in the range have changed
	while (botrow + 1 < TILE_HEIGHT_COUNT)
	{
		rcol = col;
		while (rcol <= rightcol && g_tileInfo[botrow + 1][rcol].flag == TILE_CHANGED) { rcol++; }
		if (rcol <= rightcol) { break; }
		botrow++;
		captureHeight += TILE_HEIGHT;
	}

	// Encoded from the reference frame, which tile_start_pass() just brought up to date for every changed tile.
	// A DRM frame is the live scanout buffer and can change after the compare, and then the picture sent would differ from the reference.
	if (refFrame != NULL && refWidth == frame->width && refHeight == frame->height && refBytesPerPixel == frame->bytesPerPixel)
	{
		// Whole tiles also on the right and bottom edge, out of the padded reference. The server's desktop multiplexer counts a picture
		// in 16 pixel slots, and a picture cut off at the screen edge left its count wrong, so it was kept for good or dropped too early.
		ptrdiff_t refStride = (ptrdiff_t)TILE_WIDTH_COUNT * TILE_WIDTH * refBytesPerPixel;
		tileJpeg = write_JPEG_rect(refFrame + (ptrdiff_t)y * refStride + (ptrdiff_t)x * refBytesPerPixel, refStride, captureWidth, captureHeight, refBytesPerPixel, frame->format, COMPRESSION_QUALITY, chroma420, &tileJpegLength);
	}
	else
	{
		// Without a reference the frame itself is encoded, and it ends at the screen edge
		if (x + captureWidth > frame->width) { captureWidth = frame->width - x; }
		if (y + captureHeight > frame->height) { captureHeight = frame->height - y; }
		tileJpeg = write_JPEG_rect(frame->pixels + (ptrdiff_t)y * frame->stride + (ptrdiff_t)x * frame->bytesPerPixel, frame->stride, captureWidth, captureHeight, frame->bytesPerPixel, frame->format, COMPRESSION_QUALITY, chroma420, &tileJpegLength);
	}

	// The packet header is written into the room in front of the JPEG, so the packet is sent from the encoder's buffer without a copy
	if (tileJpeg != NULL)
	{
		if (tileJpegLength > 65500)
		{
			*buffer = tileJpeg - 16;
			*bufferSize = tileJpegLength + 16;
			((unsigned short*)*buffer)[0] = (unsigned short)htons((unsigned short)MNG_JUMBO);		// Write the type
			((unsigned short*)*buffer)[1] = (unsigned short)htons((unsigned short)8);				// Write the size
			((unsigned int*)*buffer)[1] = (unsigned int)htonl(tileJpegLength + 8);					// Size of the Next Packet
			((unsigned short*)*buffer)[4] = (unsigned short)htons((unsigned short)MNG_KVM_PICTURE);	// Write the type
			((unsigned short*)*buffer)[5] = 0;														// RESERVED
			((unsigned short*)*buffer)[6] = (unsigned short)htons((unsigned short)x);				// X position
			((unsigned short*)*buffer)[7] = (unsigned short)htons((unsigned short)y);				// Y position
		}
		else
		{
			*buffer = tileJpeg - 8;
			*bufferSize = tileJpegLength + 8;
			((unsigned short*)*buffer)[0] = (unsigned short)htons((unsigned short)MNG_KVM_PICTURE);	// Write the type
			((unsigned short*)*buffer)[1] = (unsigned short)htons((unsigned short)*bufferSize);		// Write the size
			((unsigned short*)*buffer)[2] = (unsigned short)htons((unsigned short)x);				// X position
			((unsigned short*)*buffer)[3] = (unsigned short)htons((unsigned short)y);				// Y position
		}
	}

	// The region is done for this pass either way, and a failed encode leaves it stale so the next pass sends it again
	for (r = row; r <= botrow; r++)
	{
		for (c = col; c <= rightcol; c++)
		{
			g_tileInfo[r][c].flag = TILE_DONE;
			if (*buffer == NULL) { g_tileInfo[r][c].stale = 1; }
		}
	}

	return 0;
}


// Shift and width of one colour channel, from its mask
static void tile_mask_layout(unsigned long mask, int *shift, int *bits)
{
	*shift = 0;
	*bits = 0;
	if (mask == 0) { return; }
	while ((mask & 1) == 0) { mask >>= 1; (*shift)++; }
	while ((mask & 1) != 0) { mask >>= 1; (*bits)++; }
}

static unsigned char tile_channel(unsigned long pixel, unsigned long mask, int shift, int bits)
{
	unsigned long v = (pixel & mask) >> shift;
	return (unsigned char)(bits >= 8 ? (v >> (bits - 8)) : (v << (8 - bits)));
}

// Get screen buffer from the XImage structure, as RGB24 with rows and height padded to whole tiles.
// The channels come from the image's masks and byte order and the rows from bytes_per_line. Before, the shifts were fixed and
// 16 and 24 bpp rows were read as packed, so a visual with other masks got wrong colours and a padded row a skewed picture.
int getScreenBuffer(char **desktop, long long *desktopsize, XImage *image)
{
	size_t stride = (size_t)adjust_screen_size(SCREEN_WIDTH) * 3;
	size_t rows = (size_t)adjust_screen_size(SCREEN_HEIGHT);
	long long size = (long long)(stride * rows);
	int bytes = image->bits_per_pixel >> 3;
	int width = image->width;
	int height = image->height;
	int rs, rb, gs, gb, bs, bb;
	int row, col, i;

	if (*desktopsize != size || *desktop == NULL) {
		if (*desktop != NULL) { free(*desktop); }
		*desktopsize = size;
		if ((*desktop = (char *) malloc ((size_t)size)) == NULL) ILIBCRITICALEXIT(254);
	}

	if (width > adjust_screen_size(SCREEN_WIDTH)) { width = adjust_screen_size(SCREEN_WIDTH); }
	if (height > (int)rows) { height = (int)rows; }
	if (bytes < 1 || bytes > 4) { memset(*desktop, 0, (size_t)size); return 0; }

	tile_mask_layout(image->red_mask, &rs, &rb);
	tile_mask_layout(image->green_mask, &gs, &gb);
	tile_mask_layout(image->blue_mask, &bs, &bb);

	for (row = 0; row < height; row++) {
		const unsigned char *src = (const unsigned char *)image->data + (size_t)row * image->bytes_per_line;
		unsigned char *output = (unsigned char *)*desktop + (size_t)row * stride;

		for (col = 0; col < width; col++) {
			unsigned long pixel = 0;
			if (image->byte_order == LSBFirst) { for (i = bytes - 1; i >= 0; i--) { pixel = (pixel << 8) | src[i]; } }
			else { for (i = 0; i < bytes; i++) { pixel = (pixel << 8) | src[i]; } }
			src += bytes;

			*output++ = tile_channel(pixel, image->red_mask, rs, rb);
			*output++ = tile_channel(pixel, image->green_mask, gs, gb);
			*output++ = tile_channel(pixel, image->blue_mask, bs, bb);
		}
		memset(output, 0, stride - (size_t)width * 3);
	}
	memset(*desktop + (size_t)height * stride, 0, (rows - (size_t)height) * stride);

	return 0;
}


// Set the compression quality
void set_tile_compression(int type, int level)
{
	if (level > 0 && level <= 100) {
		COMPRESSION_QUALITY = level;
	}
	else {
		COMPRESSION_QUALITY = 60;
	}
}
