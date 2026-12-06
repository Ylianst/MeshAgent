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

#include "linux_kvm.h"
#include "linux_kvm_wayland.h"
#include "linux_kvm_drm.h"
#include "meshcore/meshdefines.h"
#include "microstack/ILibParsers.h"
#include "microstack/ILibAsyncSocket.h"
#include "microstack/ILibAsyncServerSocket.h"
#include "microstack/ILibProcessPipe.h"
#include <sys/wait.h>
#include <limits.h>
#include <stdint.h>
#include <time.h>
#include <pwd.h>
#include <grp.h>

#include <sys/ipc.h>
#include <sys/shm.h>
#include <poll.h>
#include <X11/extensions/XShm.h>
#include <X11/extensions/Xrandr.h>
#include <X11/keysym.h>
#include <X11/Xlib.h>
#include <dlfcn.h>

#if !defined(_FREEBSD)
	#include <sys/prctl.h>
#endif

#include "linux_events.h"
#include "linux_compression.h"

#define EXIT_SUCCESS 0
#define EXIT_FAILURE 1
extern uint32_t crc32c(uint32_t crc, const unsigned char* buf, uint32_t len);
extern char* g_ILibCrashDump_path;

typedef struct kvm_keydata
{
	int delay;
	uint8_t up;
	uint16_t data;
}kvm_keydata;

typedef enum KVM_MouseCursors
{
	KVM_MouseCursor_NOCHANGE = -1,
	KVM_MouseCursor_ARROW = 0,
	KVM_MouseCursor_APPSTARTING = 1,
	KVM_MouseCursor_CROSS = 2,
	KVM_MouseCursor_HAND = 3,
	KVM_MouseCursor_HELP = 4,
	KVM_MouseCursor_IBEAM = 5,
	KVM_MouseCursor_NO = 6,
	KVM_MouseCursor_SIZEALL = 7,
	KVM_MouseCursor_SIZENESW = 8,
	KVM_MouseCursor_SIZENS = 9,
	KVM_MouseCursor_SIZENWSE = 10,
	KVM_MouseCursor_SIZEWE = 11,
	KVM_MouseCursor_UPARROW = 12,
	KVM_MouseCursor_WAIT = 13,
	KVM_MouseCursor_NONE = 14,
	KVM_MouseCursor_NOTALLOWED = 15
}KVM_MouseCursors;

typedef struct _XkbStateNotifyEvent 
{
	int 			type;				/* XkbAnyEvent */
	unsigned long 	serial;				/* # of last req processed by server */
	int 			send_event;			/* is this from a SendEvent request? */
	void			*display;			/* Display the event was read from */
	uint64_t 		time;				/* milliseconds */
	int 			xkb_type;			/* XkbStateNotify */
	int 			device;				/* device ID */
	unsigned int 	changed;			/* mask of changed state components */
	int 			group;				/* keyboard group */
	int 			base_group;			/* base keyboard group */
	int 			latched_group;		/* latched keyboard group */
	int 			locked_group;		/* locked keyboard group */
	unsigned int	mods;				/* modifier state */
	unsigned int 	base_mods;			/* base modifier state */
	unsigned int	latched_mods;		/* latched modifiers */
	unsigned int	locked_mods;		/* locked modifiers */
	int 			compat_state;		/* compatibility state */
	unsigned char	grab_mods;			/* mods used for grabs */
	unsigned char	compat_grab_mods;	/* grab mods for non-XKB clients */
	unsigned char	lookup_mods;		/* mods sent to clients */
	unsigned char	compat_lookup_mods; /* mods sent to non-XKB clients */
	int 			ptr_buttons;		/* pointer button state */
	char			keycode;			/* keycode that caused the change */
	char 			event_type;			/* KeyPress or KeyRelease */
	char 			req_major;			/* Major opcode of request */
	char 			req_minor;			/* Minor opcode of request */
} XkbStateNotifyEvent;

int curcursor = KVM_MouseCursor_ARROW;
static int sentCursor = -1;	// Last cursor type sent to the master, -1 so the next one always goes out
int SLAVELOG = 0;

int SCREEN_NUM = 0;
int SCREEN_WIDTH = 0;
int SCREEN_HEIGHT = 0;
int SCREEN_DEPTH = 0;
int TILE_WIDTH = 0;
int TILE_HEIGHT = 0;
int TILE_WIDTH_COUNT = 0;
int TILE_HEIGHT_COUNT = 0;
int SCALING_FACTOR = 1024;		// The scaling in use, 1024 = 100%, which is also the most
int SCALING_FACTOR_NEW = 1024;	// The scaling the viewer asked for
int SCALED_WIDTH = 0;			// The size that is sent: the captured size times SCALING_FACTOR
int SCALED_HEIGHT = 0;
int FRAME_RATE_TIMER = 0;
struct tileInfo_t **g_tileInfo = NULL;
pthread_t kvmthread = (pthread_t)NULL;
Display *eventdisplay = NULL;
int g_remotepause = 0;
int g_pause = 0;
int g_restartcount = 0;
int g_totalRestartCount = 0;
int g_shutdown = 0;
int change_display = 0;
pid_t g_slavekvm = 0;
int master2slave[2] = { -1, -1 };
int slave2master[2] = { -1, -1 };
static void *g_kvmChain = NULL;
char CURRENT_XDISPLAY[256];
int CURRENT_DISPLAY_ID = -1;

kvm_monitor_info g_monitors[KVM_MAX_MONITORS];
int g_monitor_count = 0;
int SCREEN_SEL = 0;         // 0 = all monitors, 1..N = specific physical monitor
int SCREEN_SEL_TARGET = 0;
int CAPTURE_X = 0;          // top-left of capture region (0 if all monitors)
int CAPTURE_Y = 0;
int VSCREEN_WIDTH = 0;      // full virtual desktop width (all monitors combined)
int VSCREEN_HEIGHT = 0;

FILE *logFile = NULL;
int g_enableEvents = 0;
extern int gRemoteMouseRenderDefault;

// In DRM mode the slave->master pipe is non-blocking and shared with the tile stream, so every
// sender must go through the draining writer in linux_kvm_drm.c: a raw write() could truncate a
// message on a full pipe (desyncing the stream) or, blocking, re-arm the master<->slave pipe
// deadlock that the draining writer exists to prevent.
static void kvm_slave_send(const void *buffer, size_t len)
{
	if (g_kvmBackendDRM != 0)
	{
		ignore_result(kvm_drm_slave_write(buffer, len));
	}
	else
	{
		ignore_result(write(slave2master[1], buffer, len));
	}
}

int remoteMouseX = 0, remoteMouseY = 0;
static int remoteMouseInjected = 0;	// Set when this pass injected a mouse event, so the local-move check skips a pointer the X server may not have moved yet

extern char **environ;
struct timespec inputtime;
uint32_t inputcounter = 0;
int SHIFT_STATE = 0;

typedef struct x11ext_struct
{
	void *xext_lib;
	Bool(*XShmDetach)(Display *d, XShmSegmentInfo *si);
	Bool(*XShmGetImage)(Display *dis, Drawable d, XImage *image, int x, int y, unsigned long plane_mask);
	Bool(*XShmAttach)(Display *d, XShmSegmentInfo *si);
	XImage*(*XShmCreateImage)(Display *display, Visual *visual, unsigned int depth, int format, char *data, XShmSegmentInfo *shminfo, unsigned int width, unsigned int height);
}x11ext_struct;
x11ext_struct *x11ext_exports = NULL;
extern x11tst_struct *x11tst_exports;
x11_struct *x11_exports = NULL;

typedef struct xfixes_struct
{
	void *xfixes_lib;
	Bool(*XFixesSelectCursorInput)(Display *d, Window w, int i);
	Bool(*XFixesQueryExtension)(Display *d, int *eventbase, int *errorbase);
	void*(*XFixesGetCursorImage)(Display *d);
	void*(*XFixesGetCursorImageAndName)(Display *d);
}xfixes_struct;
xfixes_struct *xfixes_exports = NULL;

// XDamage, loaded like the other X libraries. Declared here, because Xdamage.h is not installed on every build host.
typedef XID kvm_Damage;
typedef struct
{
	int type;
	unsigned long serial;
	Bool send_event;
	Display *display;
	Drawable drawable;
	kvm_Damage damage;
	int level;
	Bool more;
	Time timestamp;
	XRectangle area;
	XRectangle geometry;
} kvm_XDamageNotifyEvent;
typedef struct xdamage_struct
{
	void *xdamage_lib;
	Bool(*XDamageQueryExtension)(Display *d, int *event_base, int *error_base);
	kvm_Damage(*XDamageCreate)(Display *d, Drawable drawable, int level);
} xdamage_struct;
xdamage_struct *xdamage_exports = NULL;
#define KVM_XDAMAGE_REPORT_RAW_RECTANGLES 0
#define KVM_XDAMAGE_NOTIFY 0
// Damage can miss content, direct-rendered OpenGL for one, so every so many frames the whole screen is compared as before
#define KVM_XDAMAGE_FULL_EVERY 10
xkb_struct *xkb_exports = NULL;

typedef struct xrandr_struct
{
	void *xrandr_lib;
	XRRScreenResources*(*XRRGetScreenResources)(Display *dpy, Window window);
	void(*XRRFreeScreenResources)(XRRScreenResources *resources);
	XRRCrtcInfo*(*XRRGetCrtcInfo)(Display *dpy, XRRScreenResources *resources, RRCrtc crtc);
	void(*XRRFreeCrtcInfo)(XRRCrtcInfo *crtcInfo);
} xrandr_struct;
xrandr_struct *xrandr_exports = NULL;

void kvm_keyboard_unmap_unicode_key(Display *display, int keycode)
{
	// Delete a keymapping that we created previously
	KeySym keysym_list[] = { 0 };
	x11_exports->XChangeKeyboardMapping(display, keycode, 1, keysym_list, 1);
	x11_exports->XSync(display, 0);
}
int kvm_keyboard_update_map_unicode_key(Display *display, uint16_t unicode, int keycode)
{
	char unicodestring[6];

	// Convert the unicode character to something xorg will understand
	if (sprintf_s(unicodestring, sizeof(unicodestring), "U%04X", unicode) < 0) { return(keycode); }

	// Map the unicode character to one of the unused keys above
	KeySym sym = x11_exports->XStringToKeysym(unicodestring);
	KeySym keysym_list[] = { sym, sym };
	x11_exports->XChangeKeyboardMapping(display, keycode, 2, keysym_list, 1);
	x11_exports->XSync(display, 0);
	return(keycode);
}
int kvm_keyboard_map_unicode_key(Display *display, uint16_t unicode, int *alreadyExists)
{
	KeySym *keysyms = NULL;
	int keysyms_per_keycode = 0;
	int keycode_low, keycode_high;
	int empty_keycode = 0;
	int i, j, keycodeIndex;
	char unicodestring[6];
	if (alreadyExists != NULL) { *alreadyExists = 0; }

	// Convert the unicode character to something xorg will understand
	if (sprintf_s(unicodestring, sizeof(unicodestring), "U%04X", unicode) < 0) { return(-1); }	
	KeySym sym = x11_exports->XStringToKeysym(unicodestring);
	//ILIBLOGMESSAGEX("UNICODE SYM: %X", sym);

	// Get the keycode range that is supported on this platform
	x11_exports->XDisplayKeycodes(display, &keycode_low, &keycode_high);						
	keysyms = x11_exports->XGetKeyboardMapping(display, keycode_low, keycode_high - keycode_low, &keysyms_per_keycode);

	if (alreadyExists != NULL)
	{
		int foundCode = x11_exports->XKeysymToKeycode(display, sym);
		if (foundCode != 0)
		{
			// Check to see if this mapping is the primary mapping
			keycodeIndex = (foundCode - keycode_low) * keysyms_per_keycode;
			if (keysyms[keycodeIndex] == sym && SHIFT_STATE == 0)
			{
				// We have a match!
				//ILIBLOGMESSAGEX("   Already mapped at: %d", foundCode);
				empty_keycode = foundCode;
				*alreadyExists = 1;
			}
			else
			{
				// No match!
				//ILIBLOGMESSAGEX("   Already mapped at: %d, but is not PRIMARY", foundCode);
				//ILIBLOGMESSAGEX("   keycode_low: %d , keycode_high: %d , per: %d", keycode_low, keycode_high, keysyms_per_keycode);
			}
		}
		return(empty_keycode);
	}


	if (empty_keycode == 0)
	{
		// Find an unmapped key
		for (i = keycode_low; i <= keycode_high; ++i)
		{
			int empty = 1;
			for (j = 0; j < keysyms_per_keycode; ++j)
			{
				keycodeIndex = (i - keycode_low) * keysyms_per_keycode + j;
				if (keysyms[keycodeIndex] != 0) 
				{
					empty = 0; 
					break;
				}
			}
			if (empty) 
			{
				empty_keycode = i; 
				break; 
			} // Found it!
		}


		// Map the unicode character to one of the unused keys above
		//ILIBLOGMESSAGEX("   MAPPING SYM: %x on: %d", sym, empty_keycode);

		KeySym keysym_list[] = { sym, sym };
		x11_exports->XChangeKeyboardMapping(display, empty_keycode, 2, keysym_list, 1);
		x11_exports->XSync(display, 0);

	}

	x11_exports->XFree(keysyms);
	return(empty_keycode);
}

void kvm_send_error(char *msg)
{
	int msgLen = strnlen_s(msg, 255);
	char buffer[512];

	// Otherwise this only reaches the MeshCentral viewer, so the error never shows in the agent's own log.
	fprintf(stderr, "KVM error: %s\n", msg); fflush(stderr);

	((unsigned short*)buffer)[0] = (unsigned short)htons((unsigned short)MNG_ERROR);	// Write the type
	((unsigned short*)buffer)[1] = (unsigned short)htons((unsigned short)(msgLen + 4));	// Write the size
	memcpy_s(buffer + 4, msgLen, msg, msgLen);
	kvm_slave_send(buffer, msgLen + 4);
}

KVM_MouseCursors kvm_fetch_currentCursor(Display *cursordisplay, int animated)
{
	// Identify the cursor from its image: the all-transparent check, the animated busy pointer, then the alpha CRC table
	char *cursor_image = (char*)xfixes_exports->XFixesGetCursorImage(cursordisplay);
	KVM_MouseCursors ret = KVM_MouseCursor_ARROW;	// Standard arrow when the cursor is unknown
	if (cursor_image == NULL) { return(ret); }	// XFixesGetCursorImage() returns NULL when the request fails, and every read below goes through it

	unsigned short w = ((unsigned short*)(cursor_image + 4))[0];
	unsigned short h = ((unsigned short*)(cursor_image + 6))[0];
	unsigned char alpha[65535];
	int i;

	// GTK hides the pointer while typing with a nameless 1x1 cursor whose alpha is 0, so it goes out as NONE instead of a visible pointer
	// Offset 24 (16 on 32-bit) is the pixels pointer of XFixesCursorImage, so this reads the real alpha where the CRC loop below still walks the struct tail
	unsigned long *argb = ((unsigned long**)(cursor_image + (sizeof(void*) == 8 ? 24 : 16)))[0];
	for (i = 0; i < (w*h) && (argb[i] >> 24) == 0; ++i);
	if (i == (w*h)) { x11_exports->XFree(cursor_image); return(KVM_MouseCursor_NONE); }

	if (animated)
	{
		// A hotspot in the top-left third is an arrow with a busy indicator, a central one is the watch.
		// A third fits every theme measured: the arrows sit at 4,4 of 32 (Breeze), 3,1 of 24 (Adwaita) and 6,4 of 24 (DMZ), the watches at 16,15, 11,11 and 12,12.
		unsigned short xhot = ((unsigned short*)(cursor_image + 8))[0];
		unsigned short yhot = ((unsigned short*)(cursor_image + 10))[0];
		x11_exports->XFree(cursor_image);
		return((xhot < w / 3 && yhot < h / 3) ? KVM_MouseCursor_APPSTARTING : KVM_MouseCursor_WAIT);
	}

	if (((size_t)(w*h) <= sizeof(alpha)) && ((size_t)(w*h) > 6))
	{
		// The alpha from the pixels pointer. The old walk read the struct tail as its first three pixels, and the table was computed
		// over pixels 3 to w*h-4 of that walk, so the same window of real pixels is kept.
		for (i = 0; i < (w*h); ++i) { alpha[i] = (unsigned char)(argb[i] >> 24); }
		switch (crc32c(0, alpha + 3, (uint32_t)((w*h) - 6)))
		{
			case 2788757291:			// Ubuntu 20
			case 1722092522:			// Ubuntu 9/10 (Top)
			case 2893151230:			// Ubuntu 9/10 (Bottom)
			case 3911022957:			// Ubuntu/Peppermint (Top)
			case 315617398:				// Ubuntu/Peppermint (Bottom)
			case 313635327:				// FreeBSD
			case 399455764:				// openSUSE
			case 3867633865:			// PuppyLinux (Top)
			case 2405141328:			// PuppyLinux (Bottom)
			case 2017738775:			// Raspian/CentOS (Top)
			case 1820008802:			// Raspian/CentOS (Bottom)
				ret = KVM_MouseCursor_SIZENS;
				break;

			case 2098355412:			// Ubuntu 20 (Left)
			case 1870927140:			// Ubuntu 20 (Right)
			case 3756583870:			// Ubuntu 9/10 (Left)
			case 2797106708:			// Ubuntu 9/10 (Right)
			case 1206496159:			// Ubuntu (Left)
			case 3947249005:			// Ubuntu (Right)
			case 2065486748:			// FreeBSD
			case 3817177836:			// openSUSE
			case 2760825997:			// PuppyLinux (Left)
			case 222646089:				// PuppyLinux (Right)
			case 1924105758:			// Raspian (Left)
			case 18444308:				// Raspian (Right)
				ret = KVM_MouseCursor_SIZEWE;
				break;

			case 1022545981:			// Ubuntu 20 (Bottom Left)
			case 587249781:				// Ubuntu 20 (Upper Right)
			case 465233379:				// Ubuntu 9/10 (Bottom Left)
			case 1129233427:			// Ubuntu 9/10  (Upper Right)
			case 305612954:				// Ubuntu (Bottom Left)
			case 1245488815:			// Ubuntu (Upper Right)
			case 169817074:				// FreeBSD + PuppyLinux (Bottom Left)
			case 482480649:				// FreeBSD + PuppyLinux (Upper Right)
			case 1405624986:			// openSUSE
			case 2989878302:			// Raspian (Bottom Left)
			case 21344493:				// Raspian (Upper Right)
				ret = KVM_MouseCursor_SIZENESW;
				break;

			
			case 1016474413:			// Ubuntu 20 (Upper Left)
			case 2912730571:			// Ubuntu 20 (Bottom Right)
			case 1292166613:			// Ubuntu 9/10 (Upper Left)
			case 4017655526:			// Ubuntu 9/10 (Bottom Right)
			case 799529566:				// Ubuntu (Upper Left)
			case 4056118275:			// Ubuntu (Bottom Right)
			case 2757619196:			// FreeBSD + PuppyLinux (Bottom Right)
			case 3302778157:			// FreeBSD + PuppyLinux (Upper Left)
			case 924333740:				// openSUSE
			case 2843753620:			// Raspian (Upper Left)
			case 4110212903:			// Raspian (Bottom Right)
				ret = KVM_MouseCursor_SIZENWSE;
				break;
			
			case 177740762:				// Deepin 20
			case 3606431443:			// Ubuntu 20
			case 3694153785:			// Ubuntu 9/10
			case 2280086639:			// Ubuntu
			case 920009133:				// FreeBSD + PuppyLinux
			case 2321998854:			// openSUSE
			case 926331252:				// Raspian
				ret = KVM_MouseCursor_SIZEALL;
				break;

			case 539866054:				// Deepin 20 (Normal)
			case 1802968862:			// Deepin 20 (Large)
			case 2550770000:			// Ubuntu 20
			case 3097204904:			// Ubuntu 9/10
			case 3546300886:			// Ubuntu
			case 1038978227:			// FreeBSD + PuppyLinux + openSUSE
			case 4237429080:			// Raspian
				ret = KVM_MouseCursor_ARROW;
				break;

			case 4197067144:			// Ubuntu 20
			case 2170379861:			// Ubuntu 9/10
			case 1176251007:			// Ubuntu
			case 3320936845:			// FreeBSD
			case 795881928:				// PuppyLinux
			case 134935791:				// Raspian
				ret = KVM_MouseCursor_IBEAM;
				break;

			case 3805997719:			// Deepin 20
			case 1393241229:			// Ubuntu 20
			case 990896914:				// Ubuntu 9/10
			case 3673902152:			// Ubuntu
			case 27109234:				// Raspian
			case (uint32_t)-1421461853:	// PuppyLinux
				ret = KVM_MouseCursor_HAND;
				break;

			case 3503643429:			// Deepin 20
			case 620546299:				// Ubuntu 20
			case 3463742778:			// Ubuntu
				ret = KVM_MouseCursor_WAIT;
				break;
			default:
				break;
		}
	}
		
	x11_exports->XFree(cursor_image);
	return(ret);
}

// The viewer's scaling as it is applied: a picture larger than the screen has no more detail, so more than 100% is sent as 100%
static int kvm_wanted_scaling()
{
	return (SCALING_FACTOR_NEW < 1024) ? SCALING_FACTOR_NEW : 1024;
}

// True when the viewer asked for another scaling than the one the size that is sent was made with
int kvm_scaling_changed()
{
	return (kvm_wanted_scaling() != SCALING_FACTOR);
}

// The scaled frame could not be made, so the session goes on at 100%, which needs none of that memory.
// The next pass sees a changed scaling and sends the full size. A later scaling from the viewer tries again.
void kvm_scaling_fallback()
{
	SCALING_FACTOR_NEW = 1024;
}

// Sets the size that is sent from the captured size and the viewer's scaling, and the tile grid on it.
// The viewer gets this size as the resolution, and its mouse position is in it.
void kvm_update_scaled_size()
{
	SCALING_FACTOR = kvm_wanted_scaling();
	SCALED_WIDTH = (int)((long long)SCREEN_WIDTH * SCALING_FACTOR / 1024);
	SCALED_HEIGHT = (int)((long long)SCREEN_HEIGHT * SCALING_FACTOR / 1024);
	if (SCALED_WIDTH < 1 && SCREEN_WIDTH > 0) { SCALED_WIDTH = 1; }
	if (SCALED_HEIGHT < 1 && SCREEN_HEIGHT > 0) { SCALED_HEIGHT = 1; }

	TILE_WIDTH_COUNT = (TILE_WIDTH > 0) ? (SCALED_WIDTH + TILE_WIDTH - 1) / TILE_WIDTH : 0;
	TILE_HEIGHT_COUNT = (TILE_HEIGHT > 0) ? (SCALED_HEIGHT + TILE_HEIGHT - 1) / TILE_HEIGHT : 0;
}

void kvm_send_resolution()
{
	char buffer[8];
	((unsigned short*)buffer)[0] = (unsigned short)htons((unsigned short)MNG_KVM_SCREEN);	// Write the type
	((unsigned short*)buffer)[1] = (unsigned short)htons((unsigned short)8);				// Write the size
	((unsigned short*)buffer)[2] = (unsigned short)htons((unsigned short)SCALED_WIDTH);		// X position
	((unsigned short*)buffer)[3] = (unsigned short)htons((unsigned short)SCALED_HEIGHT);	// Y position

	kvm_slave_send(buffer, sizeof(buffer));
}

// Tells the viewer to hide its own pointer when the captured picture already has the pointer in it.
// Sent only when it differs from the last cursor type sent. A viewer join clears sentCursor, so it goes out again.
void kvm_send_pointer_in_frame(int inFrame)
{
	char buffer[8];
	// remoteMouseRender (db or .msh) asks for the pointer in the picture, so the viewer's own stays hidden
	int cursor = (inFrame || gRemoteMouseRenderDefault != 0) ? KVM_MouseCursor_NONE : KVM_MouseCursor_ARROW;
	if (cursor == sentCursor) { return; }
	((unsigned short*)buffer)[0] = (unsigned short)htons((unsigned short)MNG_KVM_MOUSE_CURSOR);	// Write the type
	((unsigned short*)buffer)[1] = (unsigned short)htons((unsigned short)5);						// Write the size
	buffer[4] = (char)cursor;																	// Cursor Type
	kvm_slave_send(buffer, 5);
	sentCursor = cursor;
}

void kvm_send_display()
{
	char buffer[6];
	unsigned short sel = (g_monitor_count > 0) ? ((SCREEN_SEL == 0) ? (unsigned short)65535 : (unsigned short)SCREEN_SEL) : (unsigned short)CURRENT_DISPLAY_ID;
	((unsigned short*)buffer)[0] = (unsigned short)htons((unsigned short)MNG_KVM_SET_DISPLAY);	// Write the type
	((unsigned short*)buffer)[1] = (unsigned short)htons((unsigned short)6);					// Write the size
	((unsigned short*)buffer)[2] = (unsigned short)htons(sel);									// Display selection

	kvm_slave_send(buffer, sizeof(buffer));
}

#define BUFSIZE 65535

int kvm_server_inputdata(char* block, int blocklen);

int lockfileCheckFn(const struct dirent *ent) {
	if (ent == NULL) {
		return 0;
	}

	if (!strncmp(ent->d_name, ".X", 2) && strcmp(ent->d_name, ".X11-unix") && strcmp(ent->d_name, ".XIM-unix")) {
		return 1;
	}

	return 0;
}

void kvm_apply_monitor_selection()
{
	if (SCREEN_SEL > 0 && (SCREEN_SEL - 1) < g_monitor_count)
	{
		int idx = SCREEN_SEL - 1;
		CAPTURE_X    = g_monitors[idx].x;
		CAPTURE_Y    = g_monitors[idx].y;
		SCREEN_WIDTH  = g_monitors[idx].width;
		SCREEN_HEIGHT = g_monitors[idx].height;
	}
	else
	{
		SCREEN_SEL   = 0;
		SCREEN_SEL_TARGET = 0;
		CAPTURE_X    = 0;
		CAPTURE_Y    = 0;
		SCREEN_WIDTH  = VSCREEN_WIDTH;
		SCREEN_HEIGHT = VSCREEN_HEIGHT;
	}
}

void kvm_update_monitor_layout(kvm_monitor_info *monitors, int monitorCount, int virtualWidth, int virtualHeight)
{
	int i;
	if (monitorCount < 0) { monitorCount = 0; }
	if (monitorCount > KVM_MAX_MONITORS) { monitorCount = KVM_MAX_MONITORS; }

	g_monitor_count = 0;
	for (i = 0; i < monitorCount; ++i)
	{
		if (monitors[i].width <= 0 || monitors[i].height <= 0) { continue; }
		g_monitors[g_monitor_count] = monitors[i];
		g_monitors[g_monitor_count].id = g_monitor_count + 1;
		g_monitor_count++;
	}

	VSCREEN_WIDTH = virtualWidth;
	VSCREEN_HEIGHT = virtualHeight;
	if (g_monitor_count == 0 && (VSCREEN_WIDTH <= 0 || VSCREEN_HEIGHT <= 0))
	{
		VSCREEN_WIDTH = SCREEN_WIDTH;
		VSCREEN_HEIGHT = SCREEN_HEIGHT;
	}

	kvm_apply_monitor_selection();
}

// Maps a point of the picture to the 0 to 65535 range of the absolute pointer device, which spans the compositor's logical layout.
// The point goes through the output that holds it, or the nearest one for a point in a gap between outputs.
// Returns 0 without logical rectangles, and the caller then scales by the picture size as before.
int kvm_pointer_to_axis(int x, int y, int *axisX, int *axisY)
{
	int i, best = -1, lx0 = INT_MAX, ly0 = INT_MAX, lx1 = INT_MIN, ly1 = INT_MIN, px, py;
	long long bestDist = LLONG_MAX;
	const kvm_monitor_info *m;

	for (i = 0; i < g_monitor_count; ++i)
	{
		long long dx, dy;
		m = &g_monitors[i];
		if (m->lw <= 0 || m->lh <= 0 || m->width <= 0 || m->height <= 0) { return 0; }
		if (m->lx < lx0) { lx0 = m->lx; }
		if (m->ly < ly0) { ly0 = m->ly; }
		if (m->lx + m->lw > lx1) { lx1 = m->lx + m->lw; }
		if (m->ly + m->lh > ly1) { ly1 = m->ly + m->lh; }
		dx = (x < m->x) ? m->x - x : (x >= m->x + m->width ? x - (m->x + m->width - 1) : 0);
		dy = (y < m->y) ? m->y - y : (y >= m->y + m->height ? y - (m->y + m->height - 1) : 0);
		if (dx * dx + dy * dy < bestDist) { bestDist = dx * dx + dy * dy; best = i; }
	}
	if (best < 0) { return 0; }
	m = &g_monitors[best];
	px = x - m->x;
	if (px < 0) { px = 0; } else if (px >= m->width) { px = m->width - 1; }
	py = y - m->y;
	if (py < 0) { py = 0; } else if (py >= m->height) { py = m->height - 1; }
	// From the middle of the pixel, so a point lands in its own pixel after the compositor's rounding
	*axisX = (int)((((long long)(m->lx - lx0) * m->width + (long long)px * m->lw + m->lw / 2) * 65535) / ((long long)m->width * (lx1 - lx0)));
	*axisY = (int)((((long long)(m->ly - ly0) * m->height + (long long)py * m->lh + m->lh / 2) * 65535) / ((long long)m->height * (ly1 - ly0)));
	return 1;
}

// Enumerate physical monitors via XRandR into g_monitors[] and update capture region.
// Falls back gracefully if XRandR is unavailable.
static void kvm_enumerate_monitors()
{
	g_monitor_count = 0;
	if (xrandr_exports != NULL && xrandr_exports->XRRGetScreenResources != NULL)
	{
		Window root = x11_exports->XRootWindow(eventdisplay, SCREEN_NUM);
		XRRScreenResources *res = xrandr_exports->XRRGetScreenResources(eventdisplay, root);
		if (res != NULL)
		{
			int mi;
			for (mi = 0; mi < res->ncrtc && g_monitor_count < KVM_MAX_MONITORS; mi++)
			{
				XRRCrtcInfo *ci = xrandr_exports->XRRGetCrtcInfo(eventdisplay, res, res->crtcs[mi]);
				if (ci != NULL)
				{
					if (ci->width > 0 && ci->height > 0)
					{
						g_monitors[g_monitor_count].id     = g_monitor_count + 1;
						g_monitors[g_monitor_count].x      = ci->x;
						g_monitors[g_monitor_count].y      = ci->y;
						g_monitors[g_monitor_count].width  = (int)ci->width;
						g_monitors[g_monitor_count].height = (int)ci->height;
						g_monitor_count++;
					}
					xrandr_exports->XRRFreeCrtcInfo(ci);
				}
			}
			xrandr_exports->XRRFreeScreenResources(res);
		}
	}
	kvm_apply_monitor_selection();
}

// Send MNG_KVM_DISPLAY_INFO: per-monitor geometry (ID, X, Y, W, H) matching Windows format.
void kvm_send_display_info()
{
	int i;
	int totalSize;
	char *buffer;
	if (g_monitor_count == 0) { return; }
	totalSize = 4 + (g_monitor_count * 10); // 4-byte header + 10 bytes (5 shorts) per monitor
	buffer = (char*)ILibMemory_SmartAllocate(totalSize);
	((unsigned short*)buffer)[0] = (unsigned short)htons((unsigned short)MNG_KVM_DISPLAY_INFO);
	((unsigned short*)buffer)[1] = (unsigned short)htons((unsigned short)totalSize);
	for (i = 0; i < g_monitor_count; i++)
	{
		int base = 2 + (i * 5); // index into unsigned short array
		((unsigned short*)buffer)[base + 0] = (unsigned short)htons((unsigned short)g_monitors[i].id);
		((unsigned short*)buffer)[base + 1] = (unsigned short)htons((unsigned short)g_monitors[i].x);
		((unsigned short*)buffer)[base + 2] = (unsigned short)htons((unsigned short)g_monitors[i].y);
		((unsigned short*)buffer)[base + 3] = (unsigned short)htons((unsigned short)g_monitors[i].width);
		((unsigned short*)buffer)[base + 4] = (unsigned short)htons((unsigned short)g_monitors[i].height);
	}
	kvm_slave_send(buffer, ILibMemory_Size(buffer));
	ILibMemory_Free(buffer);
}

void getAvailableDisplays(unsigned short **array, int *len)
{
	int i;
	if (g_monitor_count > 0)
	{
		// XRandR mode: expose 65535 ("all") + 1-based physical monitor IDs
		*len = g_monitor_count + 1;
		if ((*array = (unsigned short *)malloc((*len) * sizeof(unsigned short))) == NULL) ILIBCRITICALEXIT(254);
		(*array)[0] = (unsigned short)65535; // "all monitors"
		for (i = 0; i < g_monitor_count; i++) { (*array)[i + 1] = (unsigned short)g_monitors[i].id; }
		return;
	}
	// Legacy: X11 logical screens (usually just one)
	*len = x11_exports->XScreenCount(eventdisplay);
	if ((*array = (unsigned short *)malloc((*len) * sizeof(unsigned short))) == NULL) ILIBCRITICALEXIT(254);
	for (i = 0; i < (*len); ++i)
	{
		(*array)[i] = (unsigned short)i;
	}
}

void kvm_send_display_list()
{
	unsigned short *displays = NULL;
	int len = 0;
	char* buffer;
	int totalSize = 0;
	int i;
	unsigned short currentSel;

	kvm_send_display_info(); // Send per-monitor geometry (MNG_KVM_DISPLAY_INFO) first

	getAvailableDisplays(&displays, &len);
	totalSize = 2 /*Type*/ + 2 /*length of packet*/ + 2 /*count*/ + (len * 2) /*IDs*/ + 2 /* Current display */;
	buffer = (char*)ILibMemory_SmartAllocate(totalSize);

	((unsigned short*)buffer)[0] = (unsigned short)htons((unsigned short)MNG_KVM_GET_DISPLAYS);	// Write the type
	((unsigned short*)buffer)[1] = (unsigned short)htons((unsigned short)totalSize);			// Write the size
	((unsigned short*)buffer)[2] = (unsigned short)htons((unsigned short)len);					// Count
	for (i = 0; i < len; i++)
	{
		((unsigned short*)buffer)[i + 3] = (unsigned short)htons(displays[i]);
	}
	// Current selection: 65535 = all monitors, 1..N = specific monitor (matches Windows convention)
	if (g_monitor_count > 0)
		currentSel = (SCREEN_SEL == 0) ? (unsigned short)65535 : (unsigned short)SCREEN_SEL;
	else
		currentSel = (unsigned short)CURRENT_DISPLAY_ID;
	((unsigned short*)buffer)[i + 3] = (unsigned short)htons(currentSel);

	kvm_slave_send(buffer, ILibMemory_Size(buffer));
	free(displays);
}

char Location_X11LIB[NAME_MAX];
char Location_X11TST[NAME_MAX];
char Location_X11EXT[NAME_MAX];
char Location_X11FIXES[NAME_MAX];
char Location_X11KB[NAME_MAX];
char Location_X11RANDR[NAME_MAX];
void kvm_set_x11_locations(char *libx11, char *libx11tst, char *libx11ext, char *libxfixes, char *libx11kb)
{
	if (libx11 != NULL) { strcpy_s(Location_X11LIB, sizeof(Location_X11LIB), libx11); } else { strcpy_s(Location_X11LIB, sizeof(Location_X11LIB), "libX11.so"); }
	if (libx11tst != NULL) { strcpy_s(Location_X11TST, sizeof(Location_X11TST), libx11tst); } else { strcpy_s(Location_X11TST, sizeof(Location_X11TST), "libXtst.so"); }
	if (libx11ext != NULL) { strcpy_s(Location_X11EXT, sizeof(Location_X11EXT), libx11ext); } else { strcpy_s(Location_X11EXT, sizeof(Location_X11EXT), "libXext.so"); }
	if (libxfixes != NULL) { strcpy_s(Location_X11FIXES, sizeof(Location_X11FIXES), libxfixes); } else { strcpy_s(Location_X11FIXES, sizeof(Location_X11FIXES), "libXfixes.so"); }
	if (libx11kb != NULL) { strcpy_s(Location_X11KB, sizeof(Location_X11KB), libx11kb); } else { strcpy_s(Location_X11KB, sizeof(Location_X11KB), "libxkbfile.so"); }
	strcpy_s(Location_X11RANDR, sizeof(Location_X11RANDR), "libXrandr.so");
}

int kvm_init(int displayNo)
{
	if (logFile) { fprintf(logFile, "kvm_init(%d) called\n", displayNo); fflush(logFile); }
	int dummy1, dummy2, dummy3;

	if (clock_gettime(CLOCK_MONOTONIC, &inputtime) != 0) { memset(&inputtime, 0, sizeof(inputtime)); }

	if (x11ext_exports == NULL)
	{
		x11ext_exports = ILibMemory_SmartAllocate(sizeof(x11ext_struct));
		x11ext_exports->xext_lib = dlopen(Location_X11EXT, RTLD_NOW);
		if (x11ext_exports->xext_lib)
		{
			((void**)x11ext_exports)[1] = (void*)dlsym(x11ext_exports->xext_lib, "XShmDetach");
			((void**)x11ext_exports)[2] = (void*)dlsym(x11ext_exports->xext_lib, "XShmGetImage");
			((void**)x11ext_exports)[3] = (void*)dlsym(x11ext_exports->xext_lib, "XShmAttach");
			((void**)x11ext_exports)[4] = (void*)dlsym(x11ext_exports->xext_lib, "XShmCreateImage");
		}
	}
	if (x11tst_exports == NULL)
	{
		x11tst_exports = ILibMemory_SmartAllocate(sizeof(x11tst_struct));
		x11tst_exports->x11tst_lib = dlopen(Location_X11TST, RTLD_NOW);
		if (x11tst_exports->x11tst_lib)
		{
			((void**)x11tst_exports)[1] = (void*)dlsym(x11tst_exports->x11tst_lib, "XTestFakeMotionEvent");
			((void**)x11tst_exports)[2] = (void*)dlsym(x11tst_exports->x11tst_lib, "XTestFakeButtonEvent");
			((void**)x11tst_exports)[3] = (void*)dlsym(x11tst_exports->x11tst_lib, "XTestFakeKeyEvent");
		}
	}
	if (x11_exports == NULL)
	{
		x11_exports = ILibMemory_SmartAllocate(sizeof(x11_struct));
		x11_exports->x11_lib = dlopen(Location_X11LIB, RTLD_NOW);
		if (x11_exports->x11_lib)
		{
			((void**)x11_exports)[1] = (void*)dlsym(x11_exports->x11_lib, "XOpenDisplay");
			((void**)x11_exports)[2] = (void*)dlsym(x11_exports->x11_lib, "XCloseDisplay");
			((void**)x11_exports)[3] = (void*)dlsym(x11_exports->x11_lib, "XFlush");
			((void**)x11_exports)[4] = (void*)dlsym(x11_exports->x11_lib, "XKeysymToKeycode");
			((void**)x11_exports)[5] = (void*)dlsym(x11_exports->x11_lib, "XQueryExtension");

			((void**)x11_exports)[6] = (void*)dlsym(x11_exports->x11_lib, "XConnectionNumber");
			((void**)x11_exports)[7] = (void*)dlsym(x11_exports->x11_lib, "XGetAtomName");
			((void**)x11_exports)[8] = (void*)dlsym(x11_exports->x11_lib, "XNextEvent");
			((void**)x11_exports)[9] = (void*)dlsym(x11_exports->x11_lib, "XPending");
			((void**)x11_exports)[10] = (void*)dlsym(x11_exports->x11_lib, "XRootWindow");
			((void**)x11_exports)[11] = (void*)dlsym(x11_exports->x11_lib, "XSync");
			((void**)x11_exports)[12] = (void*)dlsym(x11_exports->x11_lib, "XFree");
			((void**)x11_exports)[13] = (void*)dlsym(x11_exports->x11_lib, "XSelectInput");
			((void**)x11_exports)[14] = (void*)dlsym(x11_exports->x11_lib, "XGetWindowAttributes");
			((void**)x11_exports)[15] = (void*)dlsym(x11_exports->x11_lib, "XChangeWindowAttributes");
			((void**)x11_exports)[16] = (void*)dlsym(x11_exports->x11_lib, "XQueryPointer");
			((void**)x11_exports)[17] = (void*)dlsym(x11_exports->x11_lib, "XDisplayKeycodes");
			((void**)x11_exports)[18] = (void*)dlsym(x11_exports->x11_lib, "XGetKeyboardMapping");
			((void**)x11_exports)[19] = (void*)dlsym(x11_exports->x11_lib, "XStringToKeysym");
			((void**)x11_exports)[20] = (void*)dlsym(x11_exports->x11_lib, "XChangeKeyboardMapping");
			((void**)x11_exports)[21] = (void*)dlsym(x11_exports->x11_lib, "XScreenCount");

			((void**)x11tst_exports)[4] = (void*)x11_exports->XFlush;
			((void**)x11tst_exports)[5] = (void*)x11_exports->XKeysymToKeycode;
		}
	}
	if (xfixes_exports == NULL)
	{
		xfixes_exports = ILibMemory_SmartAllocate(sizeof(xfixes_struct));
		xfixes_exports->xfixes_lib = dlopen(Location_X11FIXES, RTLD_NOW);
		if (xfixes_exports->xfixes_lib)
		{
			((void**)xfixes_exports)[1] = (void*)dlsym(xfixes_exports->xfixes_lib, "XFixesSelectCursorInput");
			((void**)xfixes_exports)[2] = (void*)dlsym(xfixes_exports->xfixes_lib, "XFixesQueryExtension");
			((void**)xfixes_exports)[3] = (void*)dlsym(xfixes_exports->xfixes_lib, "XFixesGetCursorImage");
			((void**)xfixes_exports)[4] = (void*)dlsym(xfixes_exports->xfixes_lib, "XFixesGetCursorImageAndName");
		}
	}
	if (xdamage_exports == NULL)
	{
		xdamage_exports = ILibMemory_SmartAllocate(sizeof(xdamage_struct));
		xdamage_exports->xdamage_lib = dlopen("libXdamage.so.1", RTLD_NOW);
		if (xdamage_exports->xdamage_lib)
		{
			xdamage_exports->XDamageQueryExtension = (Bool(*)(Display*, int*, int*))dlsym(xdamage_exports->xdamage_lib, "XDamageQueryExtension");
			xdamage_exports->XDamageCreate = (kvm_Damage(*)(Display*, Drawable, int))dlsym(xdamage_exports->xdamage_lib, "XDamageCreate");
		}
	}
	if (xkb_exports == NULL)
	{
		xkb_exports = ILibMemory_SmartAllocate(sizeof(xkb_struct));
		xkb_exports->xkb_lib = dlopen(Location_X11KB, RTLD_NOW);
		if (xkb_exports->xkb_lib)
		{
			((void**)xkb_exports)[1] = (void*)dlsym(xkb_exports->xkb_lib, "XkbGetState");
			((void**)xkb_exports)[2] = (void*)dlsym(xkb_exports->xkb_lib, "XkbLockModifiers");
			((void**)xkb_exports)[3] = (void*)dlsym(xkb_exports->xkb_lib, "XkbQueryExtension");
			((void**)xkb_exports)[4] = (void*)dlsym(xkb_exports->xkb_lib, "XkbSelectEvents");
		}
	}
	if (xrandr_exports == NULL)
	{
		xrandr_exports = ILibMemory_SmartAllocate(sizeof(xrandr_struct));
		// Try unversioned name first (needs libxrandr-dev), then fall back to versioned runtime lib
		xrandr_exports->xrandr_lib = dlopen(Location_X11RANDR, RTLD_NOW);
		if (xrandr_exports->xrandr_lib == NULL) { xrandr_exports->xrandr_lib = dlopen("libXrandr.so.2", RTLD_NOW); }
		if (xrandr_exports->xrandr_lib == NULL) { xrandr_exports->xrandr_lib = dlopen("libXrandr.so.2.2.0", RTLD_NOW); }
		if (xrandr_exports->xrandr_lib)
		{
			((void**)xrandr_exports)[1] = (void*)dlsym(xrandr_exports->xrandr_lib, "XRRGetScreenResources");
			((void**)xrandr_exports)[2] = (void*)dlsym(xrandr_exports->xrandr_lib, "XRRFreeScreenResources");
			((void**)xrandr_exports)[3] = (void*)dlsym(xrandr_exports->xrandr_lib, "XRRGetCrtcInfo");
			((void**)xrandr_exports)[4] = (void*)dlsym(xrandr_exports->xrandr_lib, "XRRFreeCrtcInfo");
		}
	}

	sprintf_s(CURRENT_XDISPLAY, sizeof(CURRENT_XDISPLAY), ":%d", (int)displayNo);

	eventdisplay = x11_exports->XOpenDisplay(CURRENT_XDISPLAY);
	if (logFile) { fprintf(logFile, "XAUTHORITY is %s\n", getenv("XAUTHORITY")); fflush(logFile); }
	if (logFile) { fprintf(logFile, "DisplayString is %s\n", CURRENT_XDISPLAY); fflush(logFile); }

	if (eventdisplay == NULL)
	{
		char tmpBuff[1024];
		sprintf_s(tmpBuff, sizeof(tmpBuff), "XOpenDisplay(%s) failed, using XAUTHORITY: %s", CURRENT_XDISPLAY, getenv("XAUTHORITY"));
		if (logFile) { fprintf(logFile, "XOpenDisplay(%s) failed, using XAUTHORITY: %s\n", CURRENT_XDISPLAY, getenv("XAUTHORITY")); fflush(logFile); }
		kvm_send_error(tmpBuff);
		return(-1);
	}

	g_enableEvents = x11_exports->XQueryExtension(eventdisplay, "XTEST", &dummy1, &dummy2, &dummy3)? 1 : 0;
	if (!g_enableEvents) { printf("FATAL::::Fake motion is not supported.\n\n\n"); }

	CURRENT_DISPLAY_ID = SCREEN_NUM = DefaultScreen(eventdisplay);
	VSCREEN_WIDTH  = DisplayWidth(eventdisplay, SCREEN_NUM);
	VSCREEN_HEIGHT = DisplayHeight(eventdisplay, SCREEN_NUM);
	SCREEN_DEPTH   = DefaultDepth(eventdisplay, SCREEN_NUM);

	if (SCREEN_DEPTH < 15) {
		// fprintf(stderr, "kvm_init: We do not support display depth < 15.");
		return -1;
	}

	// Enumerate physical monitors and set SCREEN_WIDTH/HEIGHT/CAPTURE_X/Y
	kvm_enumerate_monitors();

	// Some magic numbers.
	TILE_WIDTH = 32;
	TILE_HEIGHT = 32;
	FRAME_RATE_TIMER = 100;

	kvm_update_scaled_size();

	kvm_send_resolution();
	kvm_send_display();
	tile_info_alloc();

	if (xkb_exports != NULL)
	{
		char buffer[5];
		int kberror_base = 0, major = 0, minor = 0, opcode = 0, kbevent_base = 0, kb_status = 0;

		XkbStateRec ptr;
		kb_status = xkb_exports->XkbQueryExtension(eventdisplay, &opcode, &kbevent_base, &kberror_base, &major, &minor);
		if (logFile) { fprintf(logFile, "XkbQueryExtension(): %d\n", kb_status); fflush(logFile); }
		xkb_exports->XkbGetState(eventdisplay, XkbUseCoreKbd, &ptr);
		((unsigned short*)buffer)[0] = (unsigned short)htons((unsigned short)MNG_KVM_KEYSTATE);		// Write the type
		((unsigned short*)buffer)[1] = (unsigned short)htons((unsigned short)5);					// Write the size
		buffer[4] = (((ptr.mods & 16) == 16) | (((ptr.mods & 32) == 32) << 1) | (((ptr.mods & 2) == 2) << 2));

		ignore_result(write(slave2master[1], buffer, sizeof(buffer)));
		if (logFile) { fprintf(logFile, "Keyboard Initial State: NUM[%d], SCROLL[%d], CAPS[%d]\n", (ptr.mods & 16) == 16, (ptr.mods & 32) == 32, (ptr.mods & 2) == 2); fflush(logFile); }
	}

	return 0;
}

void CheckDesktopSwitch(int checkres)
{
	UNREFERENCED_PARAMETER(checkres);
	if (g_kvmBackendDRM != 0) { return; }

	if (change_display)
	{
		if (logFile) { fprintf(logFile, "CheckDesktopSwitch: SCREEN_SEL_TARGET=%d CURRENT_DISPLAY_ID=%d\n", SCREEN_SEL_TARGET, CURRENT_DISPLAY_ID); fflush(logFile); }
		change_display = 0;

		if (g_monitor_count > 0)
		{
			// XRandR mode: switch physical monitor selection
			SCREEN_SEL = SCREEN_SEL_TARGET;
			if (SCREEN_SEL > 0 && (SCREEN_SEL - 1) < g_monitor_count)
			{
				int idx = SCREEN_SEL - 1;
				CAPTURE_X    = g_monitors[idx].x;
				CAPTURE_Y    = g_monitors[idx].y;
				SCREEN_WIDTH  = g_monitors[idx].width;
				SCREEN_HEIGHT = g_monitors[idx].height;
			}
			else
			{
				SCREEN_SEL   = 0;
				CAPTURE_X    = 0;
				CAPTURE_Y    = 0;
				SCREEN_WIDTH  = VSCREEN_WIDTH;
				SCREEN_HEIGHT = VSCREEN_HEIGHT;
			}
		}
		else
		{
			// Legacy: switch X11 logical screen
			SCREEN_NUM    = CURRENT_DISPLAY_ID;
			SCREEN_HEIGHT = DisplayHeight(eventdisplay, CURRENT_DISPLAY_ID);
			SCREEN_WIDTH  = DisplayWidth(eventdisplay, CURRENT_DISPLAY_ID);
			SCREEN_DEPTH  = DefaultDepth(eventdisplay, CURRENT_DISPLAY_ID);
			CAPTURE_X     = 0;
			CAPTURE_Y     = 0;
		}

		kvm_update_scaled_size();

		kvm_send_resolution();
		kvm_send_display();
		kvm_send_display_list(); // re-send list with updated current selection so the UI highlights the right icon
		tile_info_alloc();
	}
}

int kvm_server_inputdata(char* block, int blocklen)
{
	unsigned short type, size;
	CheckDesktopSwitch(0);

	// Decode the block header
	if (blocklen < 4) return 0;
	type = ntohs(ILibUnaligned_Read16(block));
	size = ntohs(ILibUnaligned_Read16(block + 2));
	// A command is at least its 4 byte header, so a smaller size can never be completed and the callers waited on it until their buffer was full.
	// The stream cannot be read past such a header, so what is in the buffer is dropped and reading starts again with the next data.
	if (size < 4) return blocklen;
	if (size > blocklen) return 0;

	switch (type)
	{
	case MNG_KVM_KEY_UNICODE: // Unicode Key
		if (size != 7) break;
		if (g_enableEvents && block[4] == 0)
		{
			KeyActionUnicode(((((unsigned char)block[5]) << 8) + ((unsigned char)block[6])), block[4], eventdisplay);
		}
		break;
	case MNG_KVM_KEY: // Key
		{
			if (size != 6) break;
			if (g_enableEvents)
			{
				if (logFile) { fprintf(logFile, "KeyAction(%u, %d)\n", ((unsigned char*)block)[5], block[4]); fflush(logFile); }
				KeyAction(((unsigned char*)block)[5], block[4], eventdisplay);
			}
			break;
		}
	case MNG_KVM_MOUSE: // Mouse
		{
			int x, y;
			short w = 0;
			if (size == 10 || size == 12)
			{
				// The viewer's position is in the size that is sent and relative to the captured region.
				// It is divided by the scaling, to the middle of the screen pixels it shows, then moved to absolute screen coordinates.
				x = (((int)ntohs(ILibUnaligned_Read16(block + 6))) * 1024 + 512) / SCALING_FACTOR + CAPTURE_X;
				y = (((int)ntohs(ILibUnaligned_Read16(block + 8))) * 1024 + 512) / SCALING_FACTOR + CAPTURE_Y;
				if (size == 12) w = ((short)ntohs(ILibUnaligned_Read16(block + 10)));
				if (logFile) { fprintf(logFile, "RemoteMouseMove: (%d, %d)\n", x, y); }
				// printf("x:%d, y:%d, b:%d, w:%d\n", x, y, block[5], w);
				if (g_enableEvents)
				{
					remoteMouseX = x, remoteMouseY = y;
					remoteMouseInjected = 1;
					MouseAction(x, y, (int)(unsigned char)(block[5]), w, eventdisplay);
				}
			}
			break;
		}
	case MNG_KVM_COMPRESSION: // Compression
		{
			if (size >= 10) { int fr = ((int)ntohs(ILibUnaligned_Read16(block + 8))); if (fr >= 20 && fr <= 5000) FRAME_RATE_TIMER = fr; }
			if (size >= 8) { int ns = ((int)ntohs(ILibUnaligned_Read16(block + 6))); if (ns >= 64 && ns <= 4096) SCALING_FACTOR_NEW = ns; }
			if (size >= 6) { set_tile_compression((int)block[4], (int)block[5]); }
			break;
		}
	case MNG_KVM_REFRESH: // Refresh
		{
			kvm_send_resolution();
			sentCursor = -1;	// Sent on every viewer join, so the current cursor type goes out again on the next frame

			if (size != 4) break;
			tile_request_refresh();
			break;
		}
	case MNG_KVM_PAUSE: // Pause
		{
			if (size != 5) break;
			g_remotepause = block[4];
			break;
		}
	case MNG_KVM_FRAME_RATE_TIMER:
		{
			int fr = ((int)ntohs(ILibUnaligned_Read16(block + 4)));
			if (fr >= 20 && fr <= 5000) FRAME_RATE_TIMER = fr;
			break;
		}
	case MNG_KVM_GET_DISPLAYS:
		{
			kvm_send_display_list();
			break;
		}
	case MNG_KVM_SET_DISPLAY:
		{
			unsigned short newval = ntohs(ILibUnaligned_Read16(block + 4));
			if (g_monitor_count > 0)
			{
				// XRandR mode: 65535 = all monitors, 1..N = specific physical monitor
				int newsel = (newval == 65535) ? 0 : (int)newval;
				if (newsel == SCREEN_SEL_TARGET) { break; }
				SCREEN_SEL_TARGET = newsel;
				change_display = 1;
			}
			else
			{
				// Legacy X11 screen mode
				if ((int)newval == CURRENT_DISPLAY_ID) { break; }
				CURRENT_DISPLAY_ID = (int)newval;
				SCREEN_SEL_TARGET  = 0;
				change_display = 1;
			}
			break;
		}
	}
	return size;
}


int kvm_relay_feeddata(char* buf, int len)
{
	ssize_t written = 0;
	int total = 0;
	if (g_slavekvm <= 0 || master2slave[1] < 0) { return 0; }

	// The pipe blocks, so a write ends early only when a signal interrupts it, and the rest of the input was lost then.
	// fsync() did nothing on a pipe and is gone.
	while (len > 0)
	{
		written = write(master2slave[1], buf, (size_t)len);
		if (written < 0)
		{
			if (errno == EINTR) { continue; }
			return 0;
		}
		buf += written;
		len -= (int)written;
		total += (int)written;
	}
	return total;
}

// Set the KVM pause state
void kvm_pause(int pause)
{
	g_pause = pause;
}

void kvm_server_jpegerror(char *msg)
{
	int msgLen = strnlen_s(msg, 255);
	char *buffer = (char*)ILibMemory_SmartAllocate(msgLen + 4);

	((unsigned short*)buffer)[0] = (unsigned short)htons((unsigned short)MNG_ERROR);	// Write the type
	((unsigned short*)buffer)[1] = (unsigned short)htons((unsigned short)(msgLen + 4));	// Write the size
	memcpy_s(buffer + 4, msgLen, msg, msgLen);

	kvm_slave_send(buffer, ILibMemory_Size(buffer));
}

#pragma pack(push, 1)
typedef struct bitmapdata
{
	int a;
	int r;
	int g;
	int b;
}bitmapdata;

typedef struct bitmapdata2
{
	unsigned char b;
	unsigned char g;
	unsigned char r;
	unsigned char a;
}bitmapdata2;
#pragma pack(pop)

void kvm_test_disaplymatrix(char *source, int width, int height)
{
	int i;
	int row = 0, column = 0;
	for (i = 0; i < (width*height); ++i)
	{
		printf("[%d, %d, %d, %d] ", ((bitmapdata*)source)[i].a, ((bitmapdata*)source)[i].r, ((bitmapdata*)source)[i].g, ((bitmapdata*)source)[i].b);
		if (++column == width)
		{
			column = 0;
			++row;
			printf("\n");
		}
	}
}

int kvm_createrect(char *sourcebitmap, int source_width, int source_height, int rx, int ry, int rw, int rh, char *buffer, int bufferSize)
{
	int i, len = rh * sizeof(bitmapdata*);
	if (bufferSize < len || buffer == NULL) { return(len); }
	memset(buffer, 0, len);

	bitmapdata **rows = (bitmapdata**)buffer;
	for (i = ry; (i - ry) < rh; ++i)
	{
		rows[i - ry] = (bitmapdata*)(sourcebitmap + (i*source_width * sizeof(bitmapdata)));
	}

	bitmapdata **rr = (bitmapdata**)buffer;
	for (i = 0; i < rh; ++i)
	{
		rr[i] = &(rr[i][rx]);
	}
	return(0);
}

int kvm_createrect3(unsigned long *sourcebitmap, int source_width, int source_height, int rx, int ry, int rw, int rh, char *buffer, int bufferSize)
{
	int i, len = (rw * rh * sizeof(bitmapdata2)) + (rh * sizeof(bitmapdata2*));
	if (bufferSize < len || buffer == NULL) { return(len); }
	memset(buffer, 0, len);
	
	bitmapdata2 **ret = (bitmapdata2**)buffer;
	bitmapdata2 *data = (bitmapdata2*)(buffer + (sizeof(bitmapdata2*) * rh));

	int row = 0, col = 0;

	for (i = 0; i < rh; ++i)
	{
		ret[i] = (bitmapdata2*)((char*)data + (i * rw * sizeof(bitmapdata2)));
	}

	for (i = 0; i < source_width*source_height; ++i, ++col)
	{
		if (col >= source_width) { col = 0; ++row; }
		if (row >= ry && row < (ry + rh) &&
			col >= rx && col < (rx + rw))
		{
			ret[row - rx][col - ry].a = (sourcebitmap[i] >> 24) & 0xFF;
			ret[row - rx][col - ry].r = (sourcebitmap[i] >> 16) & 0xFF;
			ret[row - rx][col - ry].g = (sourcebitmap[i] >> 8) & 0xFF;
			ret[row - rx][col - ry].b = (sourcebitmap[i] >> 0) & 0xFF;
		}
	}

	return(0);
}
int kvm_createrect2(char *sourcebitmap, int source_width, int source_height, int rx, int ry, int rw, int rh, char *buffer, int bufferSize)
{
	int i, len = rh * sizeof(bitmapdata2*);
	if (bufferSize < len || buffer == NULL) { return(len); }
	memset(buffer, 0, len);

	bitmapdata2 **rows = (bitmapdata2**)buffer;

	for (i = 0; i < rh; ++i)
	{
		rows[i] = (bitmapdata2*)(sourcebitmap + ((i + ry)*source_width * sizeof(bitmapdata2)) + (rx * sizeof(bitmapdata2)));
	}

	return(0);
}
void bitblt(char *sourcebitmap, int source_width, int source_height, int sx, int sy, int rw, int rh, char *destbitmap, int dest_width, int dest_height, int dx, int dy, int rmode)
{
	int x, y;
	char *srect, *drect;
	int srectLen = kvm_createrect3((unsigned long*)sourcebitmap, source_width, source_height, sx, sy, rw, rh, NULL, 0);
	int drectLen = kvm_createrect2(destbitmap, dest_width, dest_height, dx, dy, rw, rh, NULL, 0);

	srect = ILibMemory_SmartAllocate(srectLen);
	drect = ILibMemory_SmartAllocate(drectLen);

	kvm_createrect3((unsigned long*)sourcebitmap, source_width, source_height, sx, sy, rw, rh, srect, srectLen);
	kvm_createrect2(destbitmap, dest_width, dest_height, dx, dy, rw, rh, drect, drectLen);

	for (y = 0; y < rh; ++y)
	{
		for (x = 0; x < rw; ++x)
		{
			// XFixes cursor pixels are premultiplied ARGB, so the cursor colour is added as is and the frame only fades by the remaining alpha.
			// This used to write 255 minus the cursor colour, which drew a black I-beam as a white outline that vanished over a text area.
			int a = ((bitmapdata2**)srect)[y][x].a;
			if (a != 0)
			{
				bitmapdata2 *s = &((bitmapdata2**)srect)[y][x];
				bitmapdata2 *d = &((bitmapdata2**)drect)[y][x];
				d->r = (unsigned char)(s->r + (d->r * (255 - a)) / 255);
				d->g = (unsigned char)(s->g + (d->g * (255 - a)) / 255);
				d->b = (unsigned char)(s->b + (d->b * (255 - a)) / 255);
			}
		}
	}

	ILibMemory_Free(srect);
	ILibMemory_Free(drect);
}

void kvm_server_sighandler(int signum, siginfo_t *info, void *context)
{
	g_shutdown = 1;
}

static uint64_t kvm_relay_now_ms(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) { return 0; }
	return (((uint64_t)ts.tv_sec) * 1000ULL) + (((uint64_t)ts.tv_nsec) / 1000000ULL);
}

// A write() to the pipe can take only a part of a large picture, or be interrupted, and the rest of the picture was lost then
static int kvm_write_all(int fd, const char *buffer, size_t len)
{
	while (len > 0)
	{
		ssize_t n = write(fd, buffer, len);
		if (n < 0)
		{
			if (g_shutdown) { return -1; }
			if (errno == EINTR) { continue; }
			if (errno == EAGAIN || errno == EWOULDBLOCK)
			{
				struct pollfd pfd;
				pfd.fd = fd;
				pfd.events = POLLOUT;
				pfd.revents = 0;
				poll(&pfd, 1, 1000);
				continue;
			}
			return -1;
		}
		buffer += n;
		len -= (size_t)n;
	}
	return 0;
}

// Marks the tiles a rectangle of the captured screen touches
// The tiles of the captured size, which the damage of the X server and the drawn pointer are marked in.
// TILE_WIDTH_COUNT and TILE_HEIGHT_COUNT are the tiles of the size that is sent, fewer when the viewer scales down.
#define KVM_X11_CAPTURE_COLS ((SCREEN_WIDTH + TILE_WIDTH - 1) / TILE_WIDTH)
#define KVM_X11_CAPTURE_ROWS ((SCREEN_HEIGHT + TILE_HEIGHT - 1) / TILE_HEIGHT)

static void kvm_x11_mark_tiles(unsigned char *tiles, int x, int y, int w, int h)
{
	int c0, c1, r0, r1, r, cols = KVM_X11_CAPTURE_COLS, rows = KVM_X11_CAPTURE_ROWS;
	if (x < 0) { w += x; x = 0; }
	if (y < 0) { h += y; y = 0; }
	if (w <= 0 || h <= 0 || x >= SCREEN_WIDTH || y >= SCREEN_HEIGHT) { return; }
	c0 = x / TILE_WIDTH; c1 = (x + w - 1) / TILE_WIDTH; r0 = y / TILE_HEIGHT; r1 = (y + h - 1) / TILE_HEIGHT;
	if (c1 >= cols) { c1 = cols - 1; }
	if (r1 >= rows) { r1 = rows - 1; }
	for (r = r0; r <= r1; r++) { memset(tiles + (size_t)r * cols + c0, 1, (size_t)(c1 - c0 + 1)); }
}

// In all-displays mode the X screen is the box around every monitor, and nothing repaints the parts no monitor shows.
// Windows dragged across them leave their pixels there, so those parts are sent black.
static void kvm_x11_blank_uncovered(XImage *img)
{
	int bpp = img->bits_per_pixel / 8, y, i, j;
	if (SCREEN_SEL != 0 || g_monitor_count < 2 || bpp < 1) { return; }
	for (y = 0; y < img->height; ++y)
	{
		int x0[KVM_MAX_MONITORS], x1[KVM_MAX_MONITORS], n = 0, x = 0;
		char *row = img->data + (ptrdiff_t)y * img->bytes_per_line;

		// The monitors this row crosses, as column spans sorted by their left edge
		for (i = 0; i < g_monitor_count; ++i)
		{
			if (y < g_monitors[i].y || y >= g_monitors[i].y + g_monitors[i].height) { continue; }
			for (j = n; j > 0 && x0[j - 1] > g_monitors[i].x; --j) { x0[j] = x0[j - 1]; x1[j] = x1[j - 1]; }
			x0[j] = g_monitors[i].x;
			x1[j] = g_monitors[i].x + g_monitors[i].width;
			++n;
		}

		// Every gap between those spans, and after the last one, is cleared
		for (i = 0; i <= n; ++i)
		{
			int end = (i < n && x0[i] < img->width) ? x0[i] : img->width;
			if (end > x) { memset(row + (ptrdiff_t)x * bpp, 0, (size_t)(end - x) * bpp); }
			if (i < n && x1[i] > x) { x = x1[i]; }
		}
	}
}

// Detaches and frees the shared memory image of the capture
static void kvm_x11_image_release(Display *display, XImage **image, XShmSegmentInfo *shminfo)
{
	if (*image == NULL) { return; }
	x11ext_exports->XShmDetach(display, shminfo);
	XDestroyImage(*image);
	*image = NULL;
	shmdt(shminfo->shmaddr);
}

void* kvm_server_mainloop_x11(void* parm)
{
	int sessionUid = (int)(intptr_t)parm;
	uint64_t frameStartMs = 0;
	Window rr, cr;
	int rx, ry, wx, wy, rs;
	unsigned int mr;
	char *cimage;

	int x, y, height, width;
	int sentHideCursor = 0;
	long long desktopsize = 0;
	long long tilesize = 0;

	void *desktop = NULL;
	struct tileFrame_t frame;
	// XDamage on the capture connection: the changed tiles of a frame, the pointer drawn into the last frame, and where the pointer was
	kvm_Damage xdamage = 0;
	int damageEventBase = 0, damageErrorBase = 0, framesSinceFull = 0;
	unsigned char *damagedTiles = NULL;
	size_t damagedTilesSize = 0;
	int drawnX = 0, drawnY = 0, drawnW = 0, drawnH = 0, lastPointerX = -1, lastPointerY = -1, cursorChanged = 0;
	int pointerWanted = 0;	// Whether the last captured frame was to have the pointer drawn into it
	XImage *image = NULL;
	eventdisplay = NULL;
	Display *imagedisplay = NULL, *cursordisplay = NULL;
	void *buf = NULL;
	int event_base = 0, error_base = 0, cursor_descriptor = -1;
	int kbevent_base = 0;
	ssize_t written;
	XShmSegmentInfo shminfo;
	default_JPEG_error_handler = kvm_server_jpegerror;

	struct timeval tv;
	fd_set readset;
	fd_set errorset;
	fd_set writeset;
	XEvent XE;

	unsigned short currentDisplayId = 0;

	if (sessionUid != 0)
	{
		// Full drop, not bare setuid: keeping gid 0 / root's supplementary groups would leave the
		// X11 slave more privileged than the session user, and continuing as root after a failed
		// setuid (EAGAIN under RLIMIT_NPROC) must not happen. The DRM path does the same in
		// kvm_drm_drop_to_session_uid_with_caps().
		struct passwd *pw = getpwuid((uid_t)sessionUid);
		if (pw == NULL ||
			initgroups(pw->pw_name, pw->pw_gid) != 0 ||
			setgid(pw->pw_gid) != 0 ||
			setuid((uid_t)sessionUid) != 0)
		{
			fprintf(stderr, "KVM: privilege drop to uid %d failed (errno=%d); aborting capture child\n", sessionUid, errno);
			kvm_send_error("KVM privilege drop failed");
			return (void *)-1;
		}
	}

	if (logFile) { fprintf(logFile, "Checking $DISPLAY\n"); fflush(logFile); }
	for (char **env = environ; *env; ++env)
	{
		int envLen = (int)strnlen_s(*env, INT_MAX);
		int i = ILibString_IndexOf(*env, envLen, "=", 1);
		if (i > 0)
		{
			if (i == 7 && strncmp("DISPLAY", *env, 7) == 0)
			{
				currentDisplayId = (unsigned short)atoi(*env + i + 2);
				if (logFile) { fprintf(logFile, "ENV[DISPLAY] = %s\n", *env + i + 2); fflush(logFile); }
				break;
			}
		}
	}

	// Init the kvm
	if (logFile) { fprintf(logFile, "Before kvm_init(%d).\n", currentDisplayId); fflush(logFile); }
	if (kvm_init(currentDisplayId) != 0) { return (void*)-1; }
	kvm_send_display_list();
	//fprintf(logFile, "After kvm_init.\n"); fflush(logFile);

	g_shutdown = 0;

	struct sigaction action;
	memset(&action, 0, sizeof(action));
	action.sa_sigaction = kvm_server_sighandler;
	sigemptyset(&action.sa_mask);
	action.sa_flags = SA_SIGINFO;
	ignore_result(sigaction(SIGTERM, &action, NULL));

	//pthread_create(&kvmthread, NULL, kvm_mainloopinput, parm);
	//fprintf(logFile, "Created the kvmthread.\n"); fflush(logFile);

	int ptr = 0;
	int ptr2 = 0;
	int len = 0;
	// The size field of a command is 16 bit, so this holds any command. With 30000 bytes a larger one could never complete, the buffer filled up and the KVM shut down.
	static char pchRequest2[65536];
	ssize_t cbBytesRead = 0;

	while (!g_shutdown) 
	{
		// FRAME_RATE_TIMER is the time from one frame start to the next, not a sleep after the work, so the work no longer adds to it.
		// Input is handled while waiting, so it no longer waits for the next frame.
		for (;;)
		{
			uint64_t nowMs = kvm_relay_now_ms();
			uint64_t waitMs = 0;
			int selectResult;

			if (nowMs == 0) { waitMs = (uint64_t)FRAME_RATE_TIMER; }
			else if (frameStartMs != 0 && nowMs - frameStartMs < (uint64_t)FRAME_RATE_TIMER) { waitMs = (uint64_t)FRAME_RATE_TIMER - (nowMs - frameStartMs); }

			FD_ZERO(&readset);
			FD_ZERO(&errorset);
			FD_ZERO(&writeset);
			tv.tv_sec = (time_t)(waitMs / 1000);
			tv.tv_usec = (suseconds_t)((waitMs % 1000) * 1000);
			FD_SET(master2slave[0], &readset);
			selectResult = select(FD_SETSIZE, &readset, &writeset, &errorset, &tv);
			if (selectResult < 0 && errno == EINTR && !g_shutdown) { continue; }
			if (selectResult <= 0 || !FD_ISSET(master2slave[0], &readset)) { break; }

			cbBytesRead = read(master2slave[0], pchRequest2 + len, sizeof(pchRequest2) - len);
			if (cbBytesRead == -1 || cbBytesRead == 0 || g_shutdown)
			{
				g_shutdown = 1;
				break;
			}
			len += cbBytesRead;
			// Every complete command in the buffer is handled, and the start of an incomplete one moves to the front for the next read.
			// The length passed was that of the last read, so a command split over two reads was never completed and input stopped.
			ptr = 0;
			while (ptr < len && (ptr2 = kvm_server_inputdata((char*)pchRequest2 + ptr, len - ptr)) != 0) { ptr += ptr2; }
			if (ptr > 0 && ptr < len) { memmove(pchRequest2, pchRequest2 + ptr, (size_t)(len - ptr)); }
			len -= ptr;
			ptr = 0;

			// A frame that is already due reads input once, as before, so a busy input pipe cannot hold it back
			if (waitMs == 0) { break; }
		}
		if (g_shutdown) { break; }
		frameStartMs = kvm_relay_now_ms();
		jpeg_frame_begin();
		//fprintf(logFile, "Before CheckDesktopSwitch.\n"); fflush(logFile);
		CheckDesktopSwitch(1);
		//fprintf(logFile, "After CheckDesktopSwitch.\n"); fflush(logFile);

		// The capture connection is kept between frames, where a new one was opened for every frame.
		// DisplayWidth() and DisplayHeight() give the size at connect time, so the root window is asked, and after a resize the connection is opened again.
		if (imagedisplay != NULL)
		{
			XWindowAttributes rootAttr;
			if (x11_exports->XGetWindowAttributes(imagedisplay, RootWindowOfScreen(ScreenOfDisplay(imagedisplay, CURRENT_DISPLAY_ID)), &rootAttr) == 0 ||
				rootAttr.width != DisplayWidth(imagedisplay, CURRENT_DISPLAY_ID) || rootAttr.height != DisplayHeight(imagedisplay, CURRENT_DISPLAY_ID))
			{
				kvm_x11_image_release(imagedisplay, &image, &shminfo);
				x11_exports->XCloseDisplay(imagedisplay);
				imagedisplay = NULL;
				xdamage = 0;
			}
		}
		if (imagedisplay == NULL) { imagedisplay = x11_exports->XOpenDisplay(CURRENT_XDISPLAY); }
		if (imagedisplay == NULL) { g_shutdown = 1; break; }
		if (xdamage == 0 && xdamage_exports->XDamageQueryExtension != NULL && xdamage_exports->XDamageCreate != NULL &&
			xdamage_exports->XDamageQueryExtension(imagedisplay, &damageEventBase, &damageErrorBase))
		{
			// Damage events arrive on this connection, so the next frame starts with a whole compare
			xdamage = xdamage_exports->XDamageCreate(imagedisplay, RootWindowOfScreen(ScreenOfDisplay(imagedisplay, CURRENT_DISPLAY_ID)), KVM_XDAMAGE_REPORT_RAW_RECTANGLES);
			framesSinceFull = KVM_XDAMAGE_FULL_EVERY;
		}

		if (DisplayWidth(imagedisplay, CURRENT_DISPLAY_ID) != VSCREEN_WIDTH ||
			DisplayHeight(imagedisplay, CURRENT_DISPLAY_ID) != VSCREEN_HEIGHT ||
			DefaultDepth(eventdisplay, CURRENT_DISPLAY_ID) != SCREEN_DEPTH)
		{
			VSCREEN_WIDTH  = DisplayWidth(imagedisplay, CURRENT_DISPLAY_ID);
			VSCREEN_HEIGHT = DisplayHeight(imagedisplay, CURRENT_DISPLAY_ID);
			SCREEN_DEPTH   = DefaultDepth(imagedisplay, CURRENT_DISPLAY_ID);
			if (logFile) { fprintf(logFile, "SLAVE/KVM Virtual Screen Changed: %d x %d x %d bpp\n", VSCREEN_WIDTH, VSCREEN_HEIGHT, SCREEN_DEPTH); fflush(logFile); }

			// Re-enumerate physical monitors and update capture region
			kvm_enumerate_monitors();

			kvm_update_scaled_size();

			kvm_send_resolution();
			kvm_send_display_list();
			tile_info_alloc();
		}

		// A new scaling from the viewer: the size that is sent and its tiles are set again, and the whole picture goes out in that size
		if (kvm_scaling_changed())
		{
			kvm_update_scaled_size();
			kvm_send_resolution();
			tile_info_alloc();
		}

		cursorChanged = 0;
		if (cursordisplay == NULL)
		{
			if ((cursordisplay = x11_exports->XOpenDisplay(CURRENT_XDISPLAY)))
			{
				Window rootwin = x11_exports->XRootWindow(cursordisplay, CURRENT_DISPLAY_ID);
				if (xfixes_exports->XFixesQueryExtension(cursordisplay, &event_base, &error_base))
				{
					xfixes_exports->XFixesSelectCursorInput(cursordisplay, rootwin, 1); // Register for Cursor Change Notifications
					x11_exports->XSync(cursordisplay, 0);								// Sync with XServer
					cursor_descriptor = x11_exports->XConnectionNumber(cursordisplay);	// Set only when XFixes answered, which enables the cursor event block below
				}
				curcursor = kvm_fetch_currentCursor(cursordisplay, 0);					// Cursor Type

				if (xkb_exports != NULL)
				{
					int kberror_base = 0, major = 0, minor = 0, opcode = 0;
					if (xkb_exports->XkbQueryExtension(cursordisplay, &opcode, &kbevent_base, &kberror_base, &major, &minor))
					{
						xkb_exports->XkbSelectEvents(cursordisplay, XkbUseCoreKbd, XkbStateNotifyMask, XkbStateNotifyMask);
					}
				}
			}
		}
		else if (cursor_descriptor > 0)
		{
			// Only the events queued now, so notifies that arrive while the lookup below runs wait for the next frame
			int pending = x11_exports->XPending(cursordisplay);
			XEvent cursorXE;
			memset(&cursorXE, 0, sizeof(cursorXE));
			int cursorNotified = 0;
			int animFrames = 0;				// Nameless notifies with a new serial in this pass
			unsigned long lastSerial = 0;
			if (pending > 0)
			{
				// We have a waiting event
				while (pending-- > 0)
				{
					x11_exports->XNextEvent(cursordisplay, &XE);
					if (XE.type == (event_base + 1))
					{
						cursorXE = XE; cursorNotified = 1; cursorChanged = 1;
						// cursor_serial and cursor_name of XFixesCursorNotifyEvent, at 48 and 64 on 64-bit and 24 and 32 on 32-bit
						unsigned long serial = ((unsigned long*)((char*)&XE + (sizeof(void*) == 8 ? 48 : 24)))[0];
						unsigned long atom = ((unsigned long*)((char*)&XE + (sizeof(void*) == 8 ? 64 : 32)))[0];
						if (atom == 0 && serial != lastSerial) { ++animFrames; lastSerial = serial; } else if (atom != 0) { animFrames = 0; }
					}

					// Looked up once, from the last notify, because every lookup is an X round trip and an animated cursor queues one notify per frame.
					// One lookup per notify took 30 to 250 ms each on a Plasma X11 VM, so a screen pass grew to 3.3 s while a busy cursor animated.
					if (pending == 0 && cursorNotified != 0)
					{
						char *name = NULL;

						if (sizeof(void*) == 8)
						{
							// 64bit
							if (((uint64_t*)((char*)&cursorXE + 64))[0] != 0)
							{
								name = x11_exports->XGetAtomName(cursordisplay, ((Atom*)((char*)&cursorXE + 64))[0]);
							}
						}
						else
						{
							// 32bit
							if (((uint32_t*)((char*)&cursorXE + 32))[0] != 0)
							{
								name = x11_exports->XGetAtomName(cursordisplay, ((Atom*)((char*)&cursorXE + 32))[0]);
							}
						}
					
						if (name != NULL)
						{
							if (strcmp(name, "blank") == 0) { curcursor = KVM_MouseCursor_NONE; }
							if (strcmp(name, "bottom_left_corner") == 0 || strcmp(name, "sw-resize") == 0) { curcursor = KVM_MouseCursor_SIZENESW; }
							if (strcmp(name, "bottom_right_corner") == 0 || strcmp(name, "se-resize") == 0) { curcursor = KVM_MouseCursor_SIZENWSE; }
							if (strcmp(name, "bottom_side") == 0) { curcursor = KVM_MouseCursor_SIZENS; }
							if (strcmp(name, "col-resize") == 0 || strcmp(name, "ew-resize") == 0 || strcmp(name, "sb_h_double_arrow") == 0 || strcmp(name, "size_hor") == 0 || strcmp(name, "split_h") == 0 || strcmp(name, "h_double_arrow") == 0) { curcursor = KVM_MouseCursor_SIZEWE; }
							if (strcmp(name, "crosshair") == 0 || strcmp(name, "cross") == 0 || strcmp(name, "tcross") == 0 || strcmp(name, "cell") == 0) { curcursor = KVM_MouseCursor_CROSS; }
							if (strcmp(name, "fleur") == 0 || strcmp(name, "move") == 0 || strcmp(name, "all-scroll") == 0 || strcmp(name, "size_all") == 0) { curcursor = KVM_MouseCursor_SIZEALL; }
							if (strcmp(name, "hand1") == 0 || strcmp(name, "pointer")==0 || strcmp(name, "pointing_hand") == 0 || strcmp(name, "hand") == 0) { curcursor = KVM_MouseCursor_HAND; }
							if (strcmp(name, "hand2") == 0) { curcursor = KVM_MouseCursor_HAND; }
							if (strcmp(name, "help") == 0 || strcmp(name, "question_arrow") == 0 || strcmp(name, "whats_this") == 0) { curcursor = KVM_MouseCursor_HELP; }
							if (strcmp(name, "left_ptr") == 0 || strcmp(name, "default") == 0 || strcmp(name, "arrow") == 0 || strcmp(name, "context-menu") == 0 || strcmp(name, "top_left_arrow") == 0 || strcmp(name, "left_arrow") == 0) { curcursor = KVM_MouseCursor_ARROW; }
							if (strcmp(name, "left_side") == 0 || strcmp(name, "w-resize") == 0 || strcmp(name, "e-resize") == 0) { curcursor = KVM_MouseCursor_SIZEWE; }
							if (strcmp(name, "nesw-resize") == 0 || strcmp(name, "fd_double_arrow") == 0 || strcmp(name, "size_bdiag") == 0) { curcursor = KVM_MouseCursor_SIZENESW; }
							if (strcmp(name, "no-drop") == 0 || strcmp(name, "dnd-none") == 0) { curcursor = KVM_MouseCursor_NO; }
							if (strcmp(name, "not-allowed") == 0 || strcmp(name, "crossed_circle") == 0 || strcmp(name, "forbidden") == 0 || strcmp(name, "circle") == 0) { curcursor = KVM_MouseCursor_NOTALLOWED; }
							if (strcmp(name, "nwse-resize") == 0 || strcmp(name, "bd_double_arrow") == 0 || strcmp(name, "size_fdiag") == 0) { curcursor = KVM_MouseCursor_SIZENWSE; }
							if (strcmp(name, "progress") == 0 || strcmp(name, "left_ptr_watch") == 0 || strcmp(name, "half-busy") == 0) { curcursor = KVM_MouseCursor_APPSTARTING; }
							if (strcmp(name, "right_side") == 0) { curcursor = KVM_MouseCursor_SIZEWE; }
							if (strcmp(name, "row-resize") == 0 || strcmp(name, "ns-resize") == 0 || strcmp(name, "sb_v_double_arrow") == 0 || strcmp(name, "size_ver") == 0 || strcmp(name, "split_v") == 0 || strcmp(name, "v_double_arrow") == 0) { curcursor = KVM_MouseCursor_SIZENS; }
							if (strcmp(name, "top_left_corner") == 0 || strcmp(name, "nw-resize") == 0) { curcursor = KVM_MouseCursor_SIZENWSE; }
							if (strcmp(name, "top_right_corner") == 0 || strcmp(name, "ne-resize") == 0) { curcursor = KVM_MouseCursor_SIZENESW; }
							if (strcmp(name, "top_side") == 0) { curcursor = KVM_MouseCursor_SIZENS; }
							if (strcmp(name, "watch") == 0 || strcmp(name, "wait") == 0) { curcursor = KVM_MouseCursor_WAIT; }
							if (strcmp(name, "top_side") == 0 || strcmp(name, "n-resize") == 0 || strcmp(name, "s-resize") == 0) { curcursor = KVM_MouseCursor_SIZENS; }
							if (strcmp(name, "xterm") == 0 || strcmp(name, "ibeam") == 0 || strcmp(name, "text") == 0 || strcmp(name, "vertical-text") == 0) { curcursor = KVM_MouseCursor_IBEAM; }
							x11_exports->XFree(name);
						}
						else
						{
							// Animated cursors never carry a name: the server shows them frame by frame and libXcursor only named the container cursor.
							// Three or more nameless frames in one pass means an animation, so this is the busy pointer and not an unknown image.
							curcursor = kvm_fetch_currentCursor(cursordisplay, animFrames >= 3);
						}
					}
					if (kbevent_base != 0 && XE.type == kbevent_base)
					{
						XkbStateNotifyEvent *e = (XkbStateNotifyEvent*)&XE;
						if (e->event_type == 3) // KEY_UP
						{
							if (logFile) { fprintf(logFile, "Keyboard Evented State: NUM[%d], SCROLL[%d], CAPS[%d]\n", (e->mods & 16) == 16, (e->mods & 32) == 32, (e->mods & 2) == 2); fflush(logFile); }
							char buffer[5];
							((unsigned short*)buffer)[0] = (unsigned short)htons((unsigned short)MNG_KVM_KEYSTATE);		// Write the type
							((unsigned short*)buffer)[1] = (unsigned short)htons((unsigned short)5);					// Write the size
							buffer[4] = (((e->mods & 16) == 16) | (((e->mods & 32) == 32) << 1) | (((e->mods & 2) == 2) << 2));

							ignore_result(write(slave2master[1], buffer, sizeof(buffer)));
						}
					}
				}
			}

			// Sent after the loop and only when the type changed, so a refresh resends the current cursor to a joining viewer
			if (sentHideCursor == 0 && curcursor != sentCursor)
			{
				char buffer[8];
				((unsigned short*)buffer)[0] = (unsigned short)htons((unsigned short)MNG_KVM_MOUSE_CURSOR);	// Write the type
				((unsigned short*)buffer)[1] = (unsigned short)htons((unsigned short)5);					// Write the size
				buffer[4] = (char)curcursor;																// Cursor Type
				written = write(slave2master[1], buffer, 5);
				sentCursor = curcursor;
			}
		}

		// The shared memory image is kept too, and made again when the captured size or depth changes
		if (image != NULL && (image->width != SCREEN_WIDTH || image->height != SCREEN_HEIGHT || image->depth != SCREEN_DEPTH))
		{
			kvm_x11_image_release(imagedisplay, &image, &shminfo);
		}
		if (image == NULL)
		{
			image = x11ext_exports->XShmCreateImage(imagedisplay,
				DefaultVisual(imagedisplay, SCREEN_NUM), // Use a correct visual. Omitted for brevity     
				SCREEN_DEPTH,
				ZPixmap, NULL, &shminfo, SCREEN_WIDTH, SCREEN_HEIGHT);
			if (image != NULL)
			{
				shminfo.shmid = shmget(IPC_PRIVATE, (size_t)image->bytes_per_line * (size_t)image->height, IPC_CREAT | 0777);
				shminfo.shmaddr = image->data = (shminfo.shmid < 0) ? (char*)-1 : (char*)shmat(shminfo.shmid, 0, 0);
				shminfo.readOnly = False;
				if (image->data == (char*)-1)
				{
					if (shminfo.shmid >= 0) { shmctl(shminfo.shmid, IPC_RMID, 0); }
					image->data = NULL;
					XDestroyImage(image);
					image = NULL;
				}
				else
				{
					// Marked for removal once the server has attached it, so the segment goes away with its last user, also when this process dies
					x11ext_exports->XShmAttach(imagedisplay, &shminfo);
					x11_exports->XSync(imagedisplay, 0);
					shmctl(shminfo.shmid, IPC_RMID, 0);
				}
			}
		}

		// The tiles the X server reports as changed since the last frame. With nothing changed, nothing to send and the pointer still, the frame is skipped.
		if (xdamage != 0 && image != NULL)
		{
			size_t tiles = (size_t)KVM_X11_CAPTURE_COLS * (size_t)KVM_X11_CAPTURE_ROWS;
			int damaged = 0;
			if (damagedTilesSize != tiles)
			{
				free(damagedTiles);
				damagedTiles = (unsigned char *)malloc(tiles);
				damagedTilesSize = (damagedTiles != NULL) ? tiles : 0;
				framesSinceFull = KVM_XDAMAGE_FULL_EVERY;
			}
			if (damagedTiles != NULL) { memset(damagedTiles, 0, tiles); }
			while (x11_exports->XPending(imagedisplay) > 0)
			{
				XEvent de;
				x11_exports->XNextEvent(imagedisplay, &de);
				if (de.type == damageEventBase + KVM_XDAMAGE_NOTIFY && damagedTiles != NULL)
				{
					XRectangle *a = &((kvm_XDamageNotifyEvent*)&de)->area;
					kvm_x11_mark_tiles(damagedTiles, a->x - CAPTURE_X, a->y - CAPTURE_Y, a->width, a->height);
					damaged = 1;
				}
			}
			if (damagedTiles != NULL && drawnW > 0) { kvm_x11_mark_tiles(damagedTiles, drawnX, drawnY, drawnW, drawnH); }
			// A pointer drawn into the last frame is in the reference already. While it stays where it is, with the same image and
			// the same decision to draw it, the frame is skipped as well, so a session that only views does not capture every period.
			if (damagedTiles != NULL && !damaged && !cursorChanged && framesSinceFull < KVM_XDAMAGE_FULL_EVERY && !tile_pass_needed())
			{
				Window qr, qc;
				int qx, qy, qwx, qwy;
				unsigned int qm;
				if (x11_exports->XQueryPointer(imagedisplay, RootWindowOfScreen(ScreenOfDisplay(imagedisplay, CURRENT_DISPLAY_ID)), &qr, &qc, &qx, &qy, &qwx, &qwy, &qm) &&
					qx == lastPointerX && qy == lastPointerY &&
					pointerWanted == (cursordisplay != NULL && (gRemoteMouseRenderDefault != 0 || (remoteMouseInjected == 0 && (remoteMouseX != qx || remoteMouseY != qy)))))
				{
					framesSinceFull++;
					continue;
				}
			}
		}

		if (image != NULL)
		{
			x11ext_exports->XShmGetImage(imagedisplay,
				RootWindowOfScreen(ScreenOfDisplay(imagedisplay, CURRENT_DISPLAY_ID)),
				image,
				CAPTURE_X,
				CAPTURE_Y,
				AllPlanes);
			kvm_x11_blank_uncovered(image);
		}

		if (image == NULL) {
			g_shutdown = 1;
		}
		else 
		{
			rs = x11_exports->XQueryPointer(imagedisplay, RootWindowOfScreen(ScreenOfDisplay(imagedisplay, CURRENT_DISPLAY_ID)),
				&rr, &cr, &rx, &ry, &wx, &wy, &mr);
			if (rs == 1) { lastPointerX = rx; lastPointerY = ry; }
			drawnW = 0;
			pointerWanted = 0;
			if (rs == 1 && cursordisplay != NULL)
			{
				// XTest moves the pointer on eventdisplay and XQueryPointer reads it on imagedisplay, so in a pass with injected input rx and ry can still be the old position.
				// Without this check a browser drag counted as a local move every other pass, and the viewer pointer flipped between its own and the one drawn into the frame.
				int localMove = (remoteMouseInjected == 0 && (remoteMouseX != rx || remoteMouseY != ry));
				remoteMouseInjected = 0;
				pointerWanted = (gRemoteMouseRenderDefault != 0 || localMove);
				cimage = pointerWanted ? (char*)xfixes_exports->XFixesGetCursorImage(cursordisplay) : NULL;
				// A failed fetch draws no pointer into the frame, so it takes the unhide branch and the viewer keeps its own pointer
				if (cimage != NULL)
				{
					unsigned short w = ((unsigned short*)(cimage + 4))[0];
					unsigned short h = ((unsigned short*)(cimage + 6))[0];
					unsigned short xhot = ((unsigned short*)(cimage + 8))[0];
					unsigned short yhot = ((unsigned short*)(cimage + 10))[0];
					// Translate absolute cursor pos to capture-region-relative coordinates
					int localRx = rx - CAPTURE_X;
					int localRy = ry - CAPTURE_Y;
					unsigned short mx = (localRx > (int)xhot) ? (unsigned short)(localRx - xhot) : 0;
					unsigned short my = (localRy > (int)yhot) ? (unsigned short)(localRy - yhot) : 0;
					// Offset 24 (16 on 32-bit) holds the pixels pointer of XFixesCursorImage, the data itself follows the struct.
					// Reading from the offset itself took the pixels, atom and name fields as the first three pixels and shifted the image.
					char *pixels = (char*)((unsigned long**)(cimage + (sizeof(void*) == 8 ? 24 : 16)))[0];

					if ((mx + w) > (unsigned short)SCREEN_WIDTH)  { mx = (unsigned short)(SCREEN_WIDTH  - w); }
					if ((my + h) > (unsigned short)SCREEN_HEIGHT) { my = (unsigned short)(SCREEN_HEIGHT - h); }

					// Only render cursor if it is within the current capture region
					if (localRx >= 0 && localRx < SCREEN_WIDTH && localRy >= 0 && localRy < SCREEN_HEIGHT)
					{
						bitblt(pixels, (int)w, (int)h, 0, 0, (int)w, (int)h, image->data, SCREEN_WIDTH, SCREEN_HEIGHT, mx, my, 1);
						// The drawn pointer is no damage the X server knows of, so its tiles count as changed in this frame and the next one
						drawnX = mx; drawnY = my; drawnW = w; drawnH = h;
						if (xdamage != 0 && damagedTiles != NULL) { kvm_x11_mark_tiles(damagedTiles, drawnX, drawnY, drawnW, drawnH); }
					}

					// Gated on sentCursor, not sentHideCursor, so a refresh from a joining viewer resends the hide as well
					sentHideCursor = 1;
					if (sentCursor != KVM_MouseCursor_NONE)
					{
						char tmpbuffer[8];
						((unsigned short*)tmpbuffer)[0] = (unsigned short)htons((unsigned short)MNG_KVM_MOUSE_CURSOR);	// Write the type
						((unsigned short*)tmpbuffer)[1] = (unsigned short)htons((unsigned short)5);						// Write the size
						tmpbuffer[4] = (char)KVM_MouseCursor_NONE;														// Cursor Type
						written = write(slave2master[1], tmpbuffer, 5);
						sentCursor = KVM_MouseCursor_NONE;
					}
					x11_exports->XFree(cimage);
				}
				else
				{
					// After a hide, the event block sends curcursor on the next frame, because the hide path left sentCursor at NONE
					sentHideCursor = 0;
				}
			}
			// A 32 bpp capture is compared and encoded where it lies, every other depth goes through the RGB24 copy
			if (tile_frame_from_ximage(&frame, image) == 0)
			{
				getScreenBuffer((char **)&desktop, &desktopsize, image);
				tile_frame_from_rgb24(&frame, (const unsigned char *)desktop, (ptrdiff_t)adjust_screen_size(SCREEN_WIDTH) * 3, image->width, image->height);
			}
			if (xdamage != 0 && damagedTiles != NULL && framesSinceFull < KVM_XDAMAGE_FULL_EVERY)
			{
				frame.changed = damagedTiles;
				framesSinceFull++;
			}
			else
			{
				framesSinceFull = 0;
			}
			// Below 100% the tile code gets the frame in the size that is sent, with the pointer already drawn into it.
			// A frame that could not be scaled does not fit the tiles, so tile_start_pass() sends nothing for it.
			if (tile_scale_frame(&frame) != 0) { kvm_scaling_fallback(); }
			tile_start_pass(&frame);

			for (y = 0; y < TILE_HEIGHT_COUNT; y++) {
				for (x = 0; x < TILE_WIDTH_COUNT; x++) {
					height = TILE_HEIGHT * y;
					width = TILE_WIDTH * x;

					if (g_shutdown) { x = TILE_WIDTH_COUNT; y = TILE_HEIGHT_COUNT; break; }

					if (g_tileInfo[y][x].flag != TILE_CHANGED) {
						continue;
					}

					getTileAt(width, height, &buf, &tilesize, &frame, y, x);

					if (buf && !g_shutdown)
					{
						jpeg_frame_write_begin();
						written = kvm_write_all(slave2master[1], (char*)buf, (size_t)tilesize);
						jpeg_frame_write_end();
						if (written == -1) { /*ILIBMESSAGE("KVMBREAK-K2\r\n");*/ g_shutdown = 1; height = SCREEN_HEIGHT; width = SCREEN_WIDTH; break; }
					}
				}
			}
			jpeg_frame_end(FRAME_RATE_TIMER);
		}
	}

	if (imagedisplay != NULL)
	{
		kvm_x11_image_release(imagedisplay, &image, &shminfo);
		x11_exports->XCloseDisplay(imagedisplay);
		imagedisplay = NULL;
	}

	if (desktop != NULL) { free(desktop); desktop = NULL; }
	free(damagedTiles);
	close(slave2master[1]);
	close(master2slave[0]);
	slave2master[1] = 0;
	master2slave[0] = 0;

	//ILIBLOGMESSAGEX("UNMAPPING ALL");

	KeyActionUnicode_UNMAP_ALL(eventdisplay);
	x11_exports->XCloseDisplay(eventdisplay);
	eventdisplay  = NULL;

	if (cursordisplay != NULL)
	{
		x11_exports->XCloseDisplay(cursordisplay);
		cursordisplay = NULL;
	}

	tile_info_free();
	jpeg_output_free();
	return (void*)0;
}

void* kvm_server_mainloop(void* parm)
{
	int sessionUid = (int)(intptr_t)parm;
	kvm_screenreader_mode_t screenreaderMode = kvm_screenreader_mode_for_uid(sessionUid);
	if (screenreaderMode == KVM_SCREENREADER_MODE_DRM)
	{
		if (logFile) { fprintf(logFile, "Using DRM KVM backend\n"); fflush(logFile); }
		return kvm_server_mainloop_drm(parm);
	}
	return kvm_server_mainloop_x11(parm);
}

void kvm_relay_readSink(ILibProcessPipe_Pipe sender, char *buffer, size_t bufferLen, size_t* bytesConsumed)
{
	ILibKVM_WriteHandler writeHandler = (ILibKVM_WriteHandler)((void**)ILibMemory_Extra(sender))[0];
	void *reserved = ((void**)ILibMemory_Extra(sender))[1];
	unsigned short size;

	if (bufferLen > 4)
	{
		if (ntohs(ILibUnaligned_Read16(buffer)) == (unsigned short)MNG_JUMBO)
		{
			if (bufferLen > 8)
			{
				if (bufferLen >= (8 + (int)ntohl(ILibUnaligned_Read32(buffer + 4))))
				{
					*bytesConsumed = 8 + (int)ntohl(ILibUnaligned_Read32(buffer + 4));
					writeHandler(buffer, *bytesConsumed, reserved);
					return;
				}
			}
		}
		else
		{
			size = ntohs(ILibUnaligned_Read16(buffer + 2));
			if (size <= bufferLen)
			{
				*bytesConsumed = size;
				writeHandler(buffer, size, reserved);
				return;
			}
		}
	}
	*bytesConsumed = 0;

}

#include "../../../microstack/ILibParsers.h"

// --- KVM capture auto-recovery (session handover) -----------------------------------------------
// When a capture child exits unexpectedly (logout / user-switch / crash) the child's pipe breaks and
// kvm_relay_brokenPipeSink() runs (a deliberate viewer teardown clears this handler to NULL first, so
// it never runs then). Instead of only telling the viewer the child died, we ask the agent to
// re-derive the CURRENT console session uid and re-fork. Rate-limited so a genuinely unrecoverable
// child cannot storm-fork.
#define KVM_AUTORECOVER_DELAY_MS   1500		// let the session settle before re-deriving the uid
#define KVM_AUTORECOVER_MAX_BURST  5		// consecutive quick re-forks before we give up
#define KVM_AUTORECOVER_RESET_MS   30000	// a child that ran at least this long was healthy: reset the burst
#define KVM_FORK_RETRY_DELAY_MS     2000
#define KVM_FORK_RETRY_MAX          10

static uint64_t g_lastKvmForkMs = 0;		// monotonic ms when the current child was forked
static int g_kvmForkRetryCount = 0;
static int g_kvmForkRetryDispatch = 0;

// Implemented in agentcore.c: re-derive consoleUid()/X env and re-fork the capture child (reuses the
// same path as a live user-sessions 'changed' event).
extern void ILibDuktape_MeshAgent_RemoteDesktop_KvmAutoRecover(void *reservedPtrs);

typedef struct kvm_child_reaper
{
	void *chain;
	pid_t pid;
	uint64_t killDeadline;
} kvm_child_reaper;

static void kvm_relay_reap_shutdown(void *object)
{
	kvm_child_reaper *child = (kvm_child_reaper*)object;
	kill(child->pid, SIGKILL);
	while (waitpid(child->pid, NULL, 0) < 0 && errno == EINTR) {}
	free(child);
}

static void kvm_relay_reap(void *object)
{
	kvm_child_reaper *child = (kvm_child_reaper*)object;
	pid_t result = waitpid(child->pid, NULL, WNOHANG);
	if (result == 0 || (result < 0 && errno == EINTR))
	{
		// EOF can arrive before exit; a stuck capture must not block the agent chain.
		if (kvm_relay_now_ms() >= child->killDeadline)
		{
			kill(child->pid, SIGKILL);
			child->killDeadline = UINT64_MAX;
		}
		ILibLifeTime_AddEx(ILibGetBaseTimer(child->chain), child, 100, kvm_relay_reap, kvm_relay_reap_shutdown);
		return;
	}
	free(child);
}

static void kvm_relay_stop_child(int signalNumber)
{
	if (master2slave[1] >= 0) { close(master2slave[1]); master2slave[1] = -1; }
	if (g_slavekvm > 0)
	{
		kvm_child_reaper *child = (kvm_child_reaper*)malloc(sizeof(kvm_child_reaper));
		if (child == NULL) { ILIBCRITICALEXIT(254); }
		child->chain = g_kvmChain;
		child->pid = g_slavekvm;
		child->killDeadline = kvm_relay_now_ms() + 1000;
		g_slavekvm = 0;
		if (signalNumber != 0) { kill(child->pid, signalNumber); }
		if (child->chain == NULL || ILibIsChainBeingDestroyed(child->chain)) { kvm_relay_reap_shutdown(child); }
		else { kvm_relay_reap(child); }
	}
}

// Decide whether an unexpected child exit should trigger an automatic re-fork. Reuses g_restartcount
// as a burst gate, cleared whenever the previous child ran long enough to be considered healthy.
static int kvm_relay_should_autorecover(void)
{
	uint64_t now = kvm_relay_now_ms();
	if (g_lastKvmForkMs != 0 && (now - g_lastKvmForkMs) >= KVM_AUTORECOVER_RESET_MS)
	{
		g_restartcount = 0;
	}
	if (g_restartcount >= KVM_AUTORECOVER_MAX_BURST) { return 0; }	// give up; fall back to the viewer notice
	g_restartcount++;
	g_totalRestartCount++;
	return 1;
}

// Deferred off the broken-pipe callback (so we don't re-enter pipe teardown) to perform the recovery.
static void kvm_relay_autoRecoverSink(void *sender)
{
	if (!ILibMemory_CanaryOK(sender)) { return; }	// pipe freed (deliberate teardown) before the timer fired
	if (g_shutdown || g_slavekvm != 0) { return; }	// shutting down, or a child is already running again
	ILibDuktape_MeshAgent_RemoteDesktop_KvmAutoRecover(((void**)ILibMemory_Extra(sender))[1]);
}

static void kvm_relay_forkRetrySink(void *sender)
{
	void *reserved;
	if (!ILibMemory_CanaryOK(sender)) { return; }
	reserved = ((void**)ILibMemory_Extra(sender))[1];
	g_kvmForkRetryDispatch = 1;
	ILibDuktape_MeshAgent_RemoteDesktop_KvmAutoRecover(reserved);
	g_kvmForkRetryDispatch = 0;
}

void kvm_relay_brokenPipeSink_2(void *sender)
{
	if (!ILibMemory_CanaryOK(sender)) { return; } // pipe was freed before this 4s timer fired
	ILibKVM_WriteHandler writeHandler = (ILibKVM_WriteHandler)((void**)ILibMemory_Extra(sender))[0];
	void *reserved = ((void**)ILibMemory_Extra(sender))[1];
	char msg[] = "KVM Child process has unexpectedly exited";
	char buffer[4096];

	((unsigned short*)buffer)[0] = (unsigned short)htons((unsigned short)MNG_ERROR);		// Write the type
	((unsigned short*)buffer)[1] = (unsigned short)htons((unsigned short)(sizeof(msg) + 3));// Write the size
	memcpy_s(buffer + 4, sizeof(msg) - 1, msg, sizeof(msg) - 1);

	writeHandler(buffer, sizeof(msg) + 3, reserved);
}
void kvm_relay_brokenPipeSink(ILibProcessPipe_Pipe sender)
{
	void *chain = ((void**)ILibMemory_Extra(sender))[2];
	kvm_relay_stop_child(0);

	// The child exited without a deliberate teardown (teardown clears this handler first). Try to
	// auto-recover the session (logout / user-switch) rather than just reporting the child death.
	// Gated by g_shutdown and a burst limit so an unrecoverable child can't fork-storm; on giving up
	// we fall through to the original "child unexpectedly exited" viewer notice.
	if (!g_shutdown && kvm_relay_should_autorecover())
	{
		ILibLifeTime_AddEx(ILibGetBaseTimer(chain), sender, KVM_AUTORECOVER_DELAY_MS, kvm_relay_autoRecoverSink, NULL);
		return;
	}

	ILibLifeTime_AddEx(ILibGetBaseTimer(chain), sender, 4000, kvm_relay_brokenPipeSink_2, NULL);
}

void* kvm_relay_restart(int paused, void *processPipeMgr, ILibKVM_WriteHandler writeHandler, void *reserved, int uid, char* authToken, char *dispid)
{
	ILibProcessPipe_Pipe slave_out;

	g_kvmChain = ((ILibChain_Link*)processPipeMgr)->ParentChain;
	if (paused != 0 || !g_kvmForkRetryDispatch) { g_kvmForkRetryCount = 0; }
	kvm_relay_stop_child(SIGKILL);

	if (pipe(slave2master) != 0) { return NULL; }
	if (pipe(master2slave) != 0)
	{
		close(slave2master[0]); close(slave2master[1]);
		slave2master[0] = slave2master[1] = -1;
		return NULL;
	}

	// Two Phase is ok here, because all our fork/vfork calls always happen on the same thread
	fcntl(slave2master[0], F_SETFD, FD_CLOEXEC);
	fcntl(slave2master[1], F_SETFD, FD_CLOEXEC);
	fcntl(master2slave[0], F_SETFD, FD_CLOEXEC);
	fcntl(master2slave[1], F_SETFD, FD_CLOEXEC);

	slave_out = ILibProcessPipe_Pipe_CreateFromExistingWithExtraMemory(processPipeMgr, slave2master[0], 3 * sizeof(void*));	
	((void**)ILibMemory_Extra(slave_out))[0] = writeHandler;
	((void**)ILibMemory_Extra(slave_out))[1] = reserved;
	((void**)ILibMemory_Extra(slave_out))[2] = ((ILibChain_Link*)processPipeMgr)->ParentChain;

	g_slavekvm = fork();
	if (g_slavekvm < 0)
	{
		close(slave2master[1]);
		close(master2slave[0]); close(master2slave[1]);
		slave2master[0] = slave2master[1] = master2slave[0] = master2slave[1] = -1;
		g_slavekvm = 0;
		if (paused == 0 && ++g_kvmForkRetryCount < KVM_FORK_RETRY_MAX)
		{
			ILibLifeTime_AddEx(ILibGetBaseTimer(g_kvmChain), slave_out, KVM_FORK_RETRY_DELAY_MS, kvm_relay_forkRetrySink, NULL);
			return slave_out;
		}
		g_kvmForkRetryCount = 0;
		ILibProcessPipe_FreePipe(slave_out);
		return NULL;
	}

	if (g_slavekvm == 0) //slave
	{
		close(slave2master[0]);
		close(master2slave[1]);

		if (SLAVELOG != 0) { logFile = fopen("/tmp/slave", "w"); }

		if (g_ILibCrashDump_path != NULL)
		{
#if !defined(_FREEBSD)
			prctl(PR_SET_DUMPABLE, 1);
			if (logFile) { fprintf(logFile, "SLAVE/KVM DUMPABLE: %s\n", prctl(PR_GET_DUMPABLE, 0)?"YES":"NO"); fflush(logFile); }
#endif
		}
		else
		{
			if (logFile) { fprintf(logFile, "SLAVE/KVM CoreDumps DISABLED\n"); fflush(logFile); }
		}


		//fprintf(logFile, "Starting kvm_server_mainloop\n");
		if (authToken != NULL) { setenv("XAUTHORITY", authToken, 1); }
		if (dispid != NULL) { setenv("DISPLAY", dispid, 1); }

		kvm_server_mainloop((void*)(intptr_t)uid);
		_exit(0);
		return(NULL);
	}
	else
	{ //master
		// A child is (re)running now: clear any stale shutdown flag left by kvm_cleanup() on a restart
		// path, and stamp the fork time so the auto-recovery burst gate can tell a healthy child (ran a
		// while) from a fork storm (dies immediately).
		g_shutdown = 0;
		g_kvmForkRetryCount = 0;
		g_lastKvmForkMs = kvm_relay_now_ms();
		close(slave2master[1]);
		close(master2slave[0]);
		slave2master[0] = slave2master[1] = master2slave[0] = -1;
		if (SLAVELOG != 0) { logFile = fopen("/tmp/master", "w"); }
		char tmp[255];
		sprintf_s(tmp, sizeof(tmp), "Child KVM (pid=%d)", g_slavekvm);

		// We will asyncronously read from the pipe, so we can just return
		ILibProcessPipe_Pipe_AddPipeReadHandler(slave_out, 65535, kvm_relay_readSink);
		ILibProcessPipe_Pipe_SetBrokenPipeHandler(slave_out, kvm_relay_brokenPipeSink);
		ILibProcessPipe_Pipe_ResetMetadata(slave_out, tmp);
		return(slave_out);
	}
}


// Setup the KVM session. Return 1 if ok, 0 if it could not be setup.
void* kvm_relay_setup(void *processPipeMgr, ILibKVM_WriteHandler writeHandler, void *reserved, int uid, char *authToken, char *dispid)
{
	if (kvmthread != (pthread_t)NULL || g_slavekvm != 0) return 0;
	g_restartcount = 0;
	return kvm_relay_restart(1, processPipeMgr, writeHandler, reserved, uid, authToken, dispid);
}

// Force a KVM reset & refresh
void kvm_relay_reset()
{
	char buffer[4];
	((unsigned short*)buffer)[0] = (unsigned short)htons((unsigned short)MNG_KVM_REFRESH);	// Write the type
	((unsigned short*)buffer)[1] = (unsigned short)htons((unsigned short)4);				// Write the size
	kvm_relay_feeddata(buffer, 4);
}

// Clean up the KVM session.
void kvm_cleanup()
{
	g_shutdown = 1;
	kvm_relay_stop_child(SIGTERM);
	g_totalRestartCount = 0;
}
