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
#pragma warning(disable : 4996)

#include <stdio.h>
#include "kvm.h"
#include "tile.h"
#include "dxgi_capture.h"
#include <signal.h>
#include "input.h"
#include <Winuser.h>

#include "meshcore/meshdefines.h"
#include "microstack/ILibParsers.h"
#include "microstack/ILibAsyncSocket.h"
#include "microstack/ILibProcessPipe.h"
#include "microstack/ILibRemoteLogging.h"
#include <sas.h>

#if defined(WIN32) && !defined(_WIN32_WCE) && !defined(_MINCORE)
#define _CRTDBG_MAP_ALLOC
#include <crtdbg.h>
#endif

extern void KVM_WriteLog(ILibKVM_WriteHandler writeHandler, void *user, char *format, ...);

// #define KVMDEBUGENABLED 1
ILibProcessPipe_SpawnTypes gProcessSpawnType = ILibProcessPipe_SpawnTypes_USER;
int gProcessTSID = -1;
extern int gRemoteMouseRenderDefault;
int gRemoteMouseMoved = 0;
extern int gCurrentCursor;

#pragma pack(push, 1)
typedef struct KVMDebugLog
{
	unsigned short length;
	unsigned short logType;
	unsigned short logFlags;
	char logData[];
} KVMDebugLog;
#pragma pack(pop)

#ifdef KVMDEBUGENABLED
void KvmCriticalLog(const char *msg, const char *file, int line, int user1, int user2)
{
	int len;
	HANDLE h;
	int DontDestroy = 0;
	h = OpenMutex(MUTEX_ALL_ACCESS, FALSE, TEXT("MeshAgentKvmLogLock"));
	if (h == NULL)
	{
		if (GetLastError() != ERROR_FILE_NOT_FOUND)
			return;
		if ((h = CreateMutex(NULL, TRUE, TEXT("MeshAgentKvmLogLock"))) == NULL)
			return;
		DontDestroy = 1;
	}
	else
	{
		WaitForSingleObject(h, INFINITE);
	}
	len = sprintf_s(ILibScratchPad, sizeof(ILibScratchPad), "\r\n%s:%d (%d,%d) %s", file, line, user1, user2, msg);
	if (len > 0 && len < (int)sizeof(ILibScratchPad))
		ILibAppendStringToDiskEx("C:\\Temp\\MeshAgentKvm.log", ILibScratchPad, len);
	ReleaseMutex(h);
	if (DontDestroy == 0)
		CloseHandle(h);
}
#define KVMDEBUG(m, u)                                                     \
	{                                                                      \
		KvmCriticalLog(m, __FILE__, __LINE__, u, GetLastError());          \
		printf("KVMMSG: %s (%d,%d).\r\n", m, (int)u, (int)GetLastError()); \
	}
#define KVMDEBUG2 ILIBLOGMESSAGEX
#else
#define KVMDEBUG(m, u)
#define KVMDEBUG2(...)
#endif

int SCREEN_COUNT = -1;		// Total number of displays
int SCREEN_SEL = 0;			// Currently selected display (0 = all)
int SCREEN_SEL_TARGET = 0;	// Desired selected display (0 = all)
int SCREEN_SEL_PROCESS = 0; // In process of changing displays (0 = all)
int SCREEN_X = 0;			// Left most of current screen
int SCREEN_Y = 0;			// Top most of current screen
int SCREEN_WIDTH = 0;		// Width of current screen
int SCREEN_HEIGHT = 0;		// Height of current screen
int VSCREEN_X = 0;			// Left most of virtual screen
int VSCREEN_Y = 0;			// Top most of virtual screen
int VSCREEN_WIDTH = 0;		// Width of virtual screen
int VSCREEN_HEIGHT = 0;		// Height of virtual screen
int SCALED_WIDTH = 0;
int SCALED_HEIGHT = 0;
int PIXEL_SIZE = 0;
int SCALING_FACTOR = 1024;	   // Scaling factor, 1024 = 100%
int SCALING_FACTOR_NEW = 1024; // Desired scaling factor, 1024 = 100%
int FRAME_RATE_TIMER = 0;
HANDLE kvmthread = NULL;
int g_shutdown = 999;
int g_pause = 0;
int g_remotepause = 1;
int g_restartcount = 0;
static long long g_lastKvmSpawn = 0;	// ILibGetUptime() when the current slave was started
#define KVM_RESTART_MAX_BURST 5			// crashed slaves in a row before the session is ended
#define KVM_RESTART_RESET_MS 30000		// a slave that ran this long was healthy, so the count starts again
#define KVM_STILL_RAMP 1000				// ms of still screen after which the GDI frame period is KVM_STILL_PERIOD
#define KVM_STILL_PERIOD 2000			// longest frame period in ms on a still screen
static volatile LONG g_frameWake = 0;	// A viewer command that changes the picture arrived, so a long wait on a still screen ends
int g_slavekvm = 0;
static ILibProcessPipe_Process gChildProcess;
int kvm_relay_restart(int paused, void *pipeMgr, char *exePath, ILibKVM_WriteHandler writeHandler, void *reserved);

HANDLE hStdOut = INVALID_HANDLE_VALUE;
HANDLE hStdIn = INVALID_HANDLE_VALUE;
int ThreadRunning = 0;
int kvmConsoleMode = 0;

ILibQueue gPendingPackets = NULL;

ILibRemoteLogging gKVMRemoteLogging = NULL;
#ifdef _WINSERVICE
void kvm_slave_OnRawForwardLog(ILibRemoteLogging sender, ILibRemoteLogging_Modules module, ILibRemoteLogging_Flags flags, char *buffer, int bufferLen)
{
	if (flags <= ILibRemoteLogging_Flags_VerbosityLevel_1)
	{
		KVMDebugLog *log = (KVMDebugLog *)buffer;
		log->length = bufferLen + 1;
		log->logType = (unsigned short)module;
		log->logFlags = (unsigned short)flags;
		buffer[bufferLen] = 0;

		WriteFile(GetStdHandle(STD_ERROR_HANDLE), buffer, log->length, &bufferLen, NULL);
	}
}
#endif

void kvm_setupSasPermissions()
{
	DWORD dw = 3;
	HKEY key = NULL;

	KVMDEBUG("kvm_setupSasPermissions", 0);

	// SoftwareSASGeneration
	if (RegOpenKeyEx(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", 0, KEY_ALL_ACCESS, &key) == ERROR_SUCCESS)
	{
		RegSetValueEx(key, "SoftwareSASGeneration", 0, REG_DWORD, (BYTE *)&dw, 4);
		RegCloseKey(key);
	}
}

// Emulate the CTRL-ALT-DEL (Should work on WinXP, not on Vista & Win7)
DWORD WINAPI kvm_ctrlaltdel(LPVOID Param)
{
	UNREFERENCED_PARAMETER(Param);
	KVMDEBUG("kvm_ctrlaltdel", (int)(uintptr_t)Param);
	typedef VOID(WINAPI * SendSas)(BOOL asUser);
	SendSas sas;

	// Perform new method (Vista & Win7)
	HMODULE m = LoadLibraryExA("sas.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);

	// We need to dynamically load this, becuase it doesn't exist on Windows Core.
	// However, LOAD_LIBRARY_SEARCH_SYSTEM32 does not exist on Windows 7 SP1 / Windows Server 2008 R2 without a MSFT Patch,
	// but this patch is no longer available from MSFT, so this fallback case will only affect insecure versions of Windows 7 SP1 / Server 2008 R2
	if (m == NULL && GetLastError() == ERROR_INVALID_PARAMETER)
	{
		m = LoadLibraryA("sas.dll");
	}
	if (m != NULL)
	{
		sas = (SendSas)GetProcAddress(m, "SendSAS");
		if (sas != NULL)
		{
			kvm_setupSasPermissions();
			sas(FALSE);
		}
		FreeLibrary(m);
	}
	return 0;
}

BOOL CALLBACK DisplayInfoEnumProc(HMONITOR hMonitor, HDC hdcMonitor, LPRECT lprcMonitor, LPARAM dwData)
{
	int w, h, deviceid = 0;
	MONITORINFOEX mi;
	DWORD *selection = (DWORD *)dwData;
	UNREFERENCED_PARAMETER(hdcMonitor);
	UNREFERENCED_PARAMETER(lprcMonitor);

	ZeroMemory(&mi, sizeof(mi));
	mi.cbSize = sizeof(mi);

	// Get the display information
	if (!GetMonitorInfo(hMonitor, (LPMONITORINFO)&mi))
		return TRUE;
	if (sscanf_s(mi.szDevice, "\\\\.\\DISPLAY%d", &deviceid) != 1)
		return TRUE;
	if (--selection[0] > 0)
	{
		return TRUE;
	}

	// See if anything changed
	w = abs(mi.rcMonitor.left - mi.rcMonitor.right);
	h = abs(mi.rcMonitor.top - mi.rcMonitor.bottom);
	if (SCREEN_X != mi.rcMonitor.left || SCREEN_Y != mi.rcMonitor.top || SCREEN_WIDTH != w || SCREEN_HEIGHT != h || SCALING_FACTOR != SCALING_FACTOR_NEW)
	{
		SCREEN_X = mi.rcMonitor.left;
		SCREEN_Y = mi.rcMonitor.top;
		SCREEN_WIDTH = w;
		SCREEN_HEIGHT = h;
		SCREEN_SEL_PROCESS |= 1; // Force the new resolution to be sent to the client.
	}

	if (SCREEN_SEL != SCREEN_SEL_TARGET)
	{
		SCREEN_SEL = SCREEN_SEL_TARGET;
		SCREEN_SEL_PROCESS |= 2; // Force the display list to be sent to the client, includes the new display selection
	}

	return TRUE;
}

BOOL CALLBACK DisplayInfoEnumProc_Info(HMONITOR hMonitor, HDC hdcMonitor, LPRECT lprcMonitor, LPARAM dwData)
{
	unsigned short *buffer = (unsigned short *)dwData;
	MONITORINFOEX mi;
	UNREFERENCED_PARAMETER(hdcMonitor);
	UNREFERENCED_PARAMETER(lprcMonitor);

	ZeroMemory(&mi, sizeof(mi));
	mi.cbSize = sizeof(mi);

	// Get the display information
	if (!GetMonitorInfo(hMonitor, (LPMONITORINFO)&mi))
		return TRUE;
	int w = abs(mi.rcMonitor.left - mi.rcMonitor.right);
	int h = abs(mi.rcMonitor.top - mi.rcMonitor.bottom);

	int i = (int)(buffer[0]++);
	int offset = (5 * i) + 4;

	if ((((i + 1) * 10) + 4) > buffer[1])
	{
		return (FALSE);
	}

	buffer[offset] = (unsigned short)htons((unsigned short)(i + 1));				 // ID
	buffer[offset + 1] = (unsigned short)htons((unsigned short)(mi.rcMonitor.left)); // X
	buffer[offset + 2] = (unsigned short)htons((unsigned short)(mi.rcMonitor.top));	 // Y
	buffer[offset + 3] = (unsigned short)htons((unsigned short)(w));				 // WIDTH
	buffer[offset + 4] = (unsigned short)htons((unsigned short)(h));				 // HEIGHT
	return (TRUE);
}
void kvm_send_display_list(ILibKVM_WriteHandler writeHandler, void *reserved)
{
	int i;
	char dwData[4096];
	((unsigned short *)dwData)[0] = (unsigned short)0;
	((unsigned short *)dwData)[1] = (unsigned short)sizeof(dwData);
	((unsigned short *)dwData)[2] = (unsigned short)htons((unsigned short)MNG_KVM_DISPLAY_INFO); // Write the type
	if (EnumDisplayMonitors(NULL, NULL, DisplayInfoEnumProc_Info, (LPARAM)dwData))
	{
		((unsigned short *)dwData)[3] = (unsigned short)htons((((unsigned short *)dwData)[0]) * 10 + 4); // Length
		writeHandler(dwData + 4, (((unsigned short *)dwData)[0]) * 10 + 4, reserved);
	}

	// Not looked at the number of screens yet
	if (SCREEN_COUNT == -1)
		return;
	char *buffer = ILibMemory_AllocateA((5 + SCREEN_COUNT) * 2);
	memset(buffer, 0xFF, ILibMemory_AllocateA_Size(buffer));
	// Send the list of possible displays to remote
	if (SCREEN_COUNT == 0 || SCREEN_COUNT == 1)
	{
		// Only one display, send empty
		((unsigned short *)buffer)[0] = (unsigned short)htons((unsigned short)MNG_KVM_GET_DISPLAYS); // Write the type
		((unsigned short *)buffer)[1] = (unsigned short)htons((unsigned short)(8));					 // Write the size
		((unsigned short *)buffer)[2] = (unsigned short)htons((unsigned short)(0));					 // Screen Count
		((unsigned short *)buffer)[3] = (unsigned short)htons((unsigned short)(0));					 // Selected Screen

		writeHandler(buffer, 8, reserved);
	}
	else
	{
		// Many displays
		((unsigned short *)buffer)[0] = (unsigned short)htons((unsigned short)MNG_KVM_GET_DISPLAYS);	  // Write the type
		((unsigned short *)buffer)[1] = (unsigned short)htons((unsigned short)(10 + (2 * SCREEN_COUNT))); // Write the size
		((unsigned short *)buffer)[2] = (unsigned short)htons((unsigned short)(SCREEN_COUNT + 1));		  // Screen Count
		((unsigned short *)buffer)[3] = (unsigned short)htons((unsigned short)(-1));					  // Possible Screen (ALL)
		for (i = 0; i < SCREEN_COUNT; i++)
		{
			((unsigned short *)buffer)[4 + i] = (unsigned short)htons((unsigned short)(i + 1)); // Possible Screen
		}
		if (SCREEN_SEL == 0)
		{
			((unsigned short *)buffer)[4 + i] = (unsigned short)htons((unsigned short)(-1)); // Selected Screen (All)
		}
		else
		{
			((unsigned short *)buffer)[4 + i] = (unsigned short)htons((unsigned short)(SCREEN_SEL)); // Selected Screen
		}

		writeHandler(buffer, (10 + (2 * SCREEN_COUNT)), reserved);
	}
}

int kvm_server_currentDesktopname = 0;
void CheckDesktopSwitch(int checkres, ILibKVM_WriteHandler writeHandler, void *reserved)
{
	int x, y, w, h;
	HDESK desktop;
	HDESK desktop2;
	char name[64];

	// KVMDEBUG("CheckDesktopSwitch", checkres);

	// Check desktop switch
	if ((desktop2 = GetThreadDesktop(GetCurrentThreadId())) == NULL)
	{
		KVMDEBUG("GetThreadDesktop Error", 0);
	} // CloseDesktop() is not needed
	if ((desktop = OpenInputDesktop(0, TRUE,
									DESKTOP_CREATEMENU |
										DESKTOP_CREATEWINDOW |
										DESKTOP_ENUMERATE |
										DESKTOP_HOOKCONTROL |
										DESKTOP_WRITEOBJECTS |
										DESKTOP_READOBJECTS |
										DESKTOP_SWITCHDESKTOP |
										GENERIC_WRITE)) == NULL)
	{
		KVMDEBUG("OpenInputDesktop Error", 0);
	}

	if (SetThreadDesktop(desktop) == 0)
	{
		if (CloseDesktop(desktop) == 0)
		{
			KVMDEBUG("CloseDesktop1 Error", 0);
		}
		desktop = desktop2;
	}
	else
	{
		CloseDesktop(desktop2);
	}

	// Check desktop name switch
	if (GetUserObjectInformationA(desktop, UOI_NAME, name, 63, 0))
	{
		ILibRemoteLogging_printf(gKVMRemoteLogging, ILibRemoteLogging_Modules_Agent_KVM, ILibRemoteLogging_Flags_VerbosityLevel_1, "KVM [SLAVE]: Current desktop = %s", name);

		// KVMDEBUG(name, 0);
		if (kvm_server_currentDesktopname == 0)
		{
			// This is the first time we come here.
			kvm_server_currentDesktopname = ((int *)name)[0];
			ILibRemoteLogging_printf(gKVMRemoteLogging, ILibRemoteLogging_Modules_Agent_KVM, ILibRemoteLogging_Flags_VerbosityLevel_1, "KVM [SLAVE]: Initial desktop captured: %s", name);
		}
		else
		{
			// If the desktop name has changed, switch to it instead of shutting down
			if (kvm_server_currentDesktopname != ((int *)name)[0])
			{
				KVMDEBUG("DESKTOP NAME CHANGE DETECTED, switching session", 0);
				ILibRemoteLogging_printf(gKVMRemoteLogging, ILibRemoteLogging_Modules_Agent_KVM, ILibRemoteLogging_Flags_VerbosityLevel_1, "KVM [SLAVE]: Desktop switched to: %s (UAC/Lock screen detected)", name);
				kvm_server_currentDesktopname = ((int *)name)[0];
				// Force screen refresh after desktop switch
				if (checkres != 0)
				{
					kvm_server_SetResolution(writeHandler, reserved);
				}
			}
		}
	}
	else
	{
		KVMDEBUG("GetUserObjectInformation Error", 0);
		ILibRemoteLogging_printf(gKVMRemoteLogging, ILibRemoteLogging_Modules_Agent_KVM, ILibRemoteLogging_Flags_VerbosityLevel_1, "KVM [SLAVE]: Failed to get desktop information");
	}

	// See if the number of displays has changed
	x = GetSystemMetrics(SM_CMONITORS);
	if (SCREEN_COUNT != x)
	{
		SCREEN_COUNT = x;
		kvm_send_display_list(writeHandler, reserved);
	}

	// Check resolution change
	if (checkres != 0 && g_shutdown == 0)
	{
		VSCREEN_X = GetSystemMetrics(SM_XVIRTUALSCREEN);
		VSCREEN_Y = GetSystemMetrics(SM_YVIRTUALSCREEN);
		VSCREEN_WIDTH = GetSystemMetrics(SM_CXVIRTUALSCREEN);
		VSCREEN_HEIGHT = GetSystemMetrics(SM_CYVIRTUALSCREEN);

		if (SCREEN_SEL_TARGET == 0)
		{
			if (VSCREEN_WIDTH == 0)
			{
				// Old style, one display only. Added this just in case VIRTUALSCREEN does not work.
				x = 0;
				y = 0;
				w = GetSystemMetrics(SM_CXSCREEN);
				h = GetSystemMetrics(SM_CYSCREEN);
			}
			else
			{
				// New style, entire virtual desktop
				x = VSCREEN_X;
				y = VSCREEN_Y;
				w = VSCREEN_WIDTH;
				h = VSCREEN_HEIGHT;
			}

			if (SCREEN_X != x || SCREEN_Y != y || SCREEN_WIDTH != w || SCREEN_HEIGHT != h || SCALING_FACTOR != SCALING_FACTOR_NEW)
			{
				// printf("RESOLUTION CHANGED! (supposedly)\n");
				SCREEN_X = x;
				SCREEN_Y = y;
				SCREEN_WIDTH = w;
				SCREEN_HEIGHT = h;
				kvm_server_SetResolution(writeHandler, reserved);
			}

			if (SCREEN_SEL_TARGET != SCREEN_SEL)
			{
				SCREEN_SEL = SCREEN_SEL_TARGET;
				kvm_send_display_list(writeHandler, reserved);
			}
		}
		else
		{
			// Get the list of monitors
			if (SCREEN_SEL_PROCESS == 0)
			{
				DWORD selection = SCREEN_SEL_TARGET;
				if (EnumDisplayMonitors(NULL, NULL, DisplayInfoEnumProc, (LPARAM)&selection))
				{
					// Set the resolution
					if (SCREEN_SEL_PROCESS & 1)
						kvm_server_SetResolution(writeHandler, reserved);
					if (SCREEN_SEL_PROCESS & 2)
						kvm_send_display_list(writeHandler, reserved);
				}
				SCREEN_SEL_PROCESS = 0;
			}
		}
	}
}

unsigned char g_blockinput = 0;

// Feed network data into the KVM. Return the number of bytes consumed.
// This method consumes a single command.
int kvm_server_inputdata(char *block, int blocklen, ILibKVM_WriteHandler writeHandler, void *reserved)
{
	unsigned short type, size;

	// Decode the block header
	if (blocklen < 4)
		return 0;

	ILibRemoteLogging_printf(gKVMRemoteLogging, ILibRemoteLogging_Modules_Agent_KVM, ILibRemoteLogging_Flags_VerbosityLevel_2, "KVM [SLAVE]: Handle Input [Len = %d]", blocklen);
	// KVMDEBUG("kvm_server_inputdata", blocklen);
	CheckDesktopSwitch(0, writeHandler, reserved);

	type = ntohs(((unsigned short *)(block))[0]);
	size = ntohs(((unsigned short *)(block))[1]);

	ILibRemoteLogging_printf(gKVMRemoteLogging, ILibRemoteLogging_Modules_Agent_KVM, ILibRemoteLogging_Flags_VerbosityLevel_2, "KVM [SLAVE]: Handle Input [Len = %d, type = %u, size = %u]", blocklen, type, size);

	// A command is at least its 4 byte header, so a smaller size can never be completed and the callers waited on it for good.
	// The stream cannot be read past such a header, so what is in the buffer is dropped and reading starts again with the next data.
	if (size < 4)
		return blocklen;
	if (size > blocklen)
		return 0;

	// printf("INPUT: %d, %d\r\n", type, size);

	switch (type)
	{
	case MNG_KVM_INPUT_LOCK:
		// 0 = unlock
		// 1 = lock
		// 2 = query
		if (size == 5)
		{
			switch (block[4])
			{
			case 0:
				g_blockinput = 0;
				BlockInput(0);
				break;
			case 1:
				g_blockinput = 1;
				BlockInput(1);
				break;
			case 2:
				break;
			default:
				return (size);
				break;
			}

			unsigned char buffer[5];
			((unsigned short *)buffer)[0] = (unsigned short)htons((unsigned short)MNG_KVM_INPUT_LOCK); // Write the type
			((unsigned short *)buffer)[1] = (unsigned short)htons((unsigned short)5);				   // Write the size
			buffer[4] = g_blockinput;																   // status

			writeHandler((char *)buffer, 5, reserved);
		}

		break;
	case MNG_KVM_KEY: // Key
	{
		if (size != 6)
			break;
		// KVM_WriteLog(writeHandler, reserved, "Key[%u] UP: %d", (unsigned char)(block[5]), block[4]);
		KeyAction(block[5], block[4]);
		InterlockedExchange(&g_frameWake, 1);
		break;
	}
	case MNG_KVM_KEY_UNICODE: // Unicode key
	{
		if (size != 7)
			break;
		// KVM_WriteLog(writeHandler, reserved, "UnicodeKey[%u] UP: %d", ((((unsigned char)block[5]) << 8) + ((unsigned char)block[6])), block[4]);
		KeyActionUnicode(((((unsigned char)block[5]) << 8) + ((unsigned char)block[6])), block[4]);
		InterlockedExchange(&g_frameWake, 1);
		break;
	}
	case MNG_KVM_MOUSE: // Mouse
	{
		double x, y;
		short w = 0;
		KVM_MouseCursors curcursor = KVM_MouseCursor_NOCHANGE;

		if (size == 10 || size == 12)
		{
			gRemoteMouseMoved = 1;

			// Get positions and scale correctly
			x = (double)ntohs(((short *)(block))[3]) * 1024 / SCALING_FACTOR;
			y = (double)ntohs(((short *)(block))[4]) * 1024 / SCALING_FACTOR;

			// Add relative display position
			x += fabs((double)(SCREEN_X - VSCREEN_X));
			y += fabs((double)(SCREEN_Y - VSCREEN_Y));

			// Scale back to the virtual screen
			x = (x * ((double)SCREEN_WIDTH / (double)VSCREEN_WIDTH)) * (double)65535;
			y = (y * ((double)SCREEN_HEIGHT / (double)VSCREEN_HEIGHT)) * (double)65535;

			// Perform the mouse movement
			if (size == 12)
				w = ((short)ntohs(((short *)(block))[5]));
			MouseAction((((double)x / (double)SCREEN_WIDTH)), (((double)y / (double)SCREEN_HEIGHT)), (int)(unsigned char)(block[5]), w);
			// A button or the wheel changes the screen, a mouse that only moves does not
			if (block[5] != 0 || w != 0) { InterlockedExchange(&g_frameWake, 1); }
		}
		break;
	}
	case MNG_KVM_COMPRESSION: // Compression
	{
		if (size >= 10)
		{
			int fr = ((int)ntohs(((unsigned short *)(block + 8))[0]));
			if (fr >= 20 && fr <= 5000)
				FRAME_RATE_TIMER = fr;
		}
		if (size >= 8)
		{
			int ns = ((int)ntohs(((unsigned short *)(block + 6))[0]));
			if (ns >= 64 && ns <= 4096)
			{
				if (ns != SCALING_FACTOR_NEW) { InterlockedExchange(&g_frameWake, 1); }
				SCALING_FACTOR_NEW = ns;
			}
		}
		if (size >= 6)
		{
			set_tile_compression((int)block[4], (int)block[5]);
		}
		break;
	}
	case MNG_KVM_REFRESH: // Refresh
	{
		char buffer[8];
		if (size != 4)
			break;

		((unsigned short *)buffer)[0] = (unsigned short)htons((unsigned short)MNG_KVM_SCREEN); // Write the type
		((unsigned short *)buffer)[1] = (unsigned short)htons((unsigned short)8);			   // Write the size
		((unsigned short *)buffer)[2] = (unsigned short)htons((unsigned short)SCALED_WIDTH);   // X position
		((unsigned short *)buffer)[3] = (unsigned short)htons((unsigned short)SCALED_HEIGHT);  // Y position

		writeHandler((char *)buffer, 8, reserved);

		// Send the list of available displays
		kvm_send_display_list(writeHandler, reserved);

		// The next pass sends the whole screen again
		tile_request_refresh();
		InterlockedExchange(&g_frameWake, 1);

		break;
	}
	case MNG_KVM_PAUSE: // Pause
	{
		if (size != 5)
			break;
		g_remotepause = block[4];
		break;
	}
	case MNG_KVM_FRAME_RATE_TIMER:
	{
		int fr = ((int)ntohs(((unsigned short *)(block))[2]));
		if (fr >= 20 && fr <= 5000)
			FRAME_RATE_TIMER = fr;
		break;
	}
	case MNG_KVM_INIT_TOUCH:
	{
		// Attempt to initialized touch support
		char buffer[6];
		unsigned short r = (unsigned short)TouchInit();
		((unsigned short *)buffer)[0] = (unsigned short)htons((unsigned short)MNG_KVM_INIT_TOUCH); // Write the type
		((unsigned short *)buffer)[1] = (unsigned short)htons((unsigned short)6);				   // Write the size
		((unsigned short *)buffer)[2] = (unsigned short)htons(r);								   // Write the return code

		writeHandler((char *)buffer, 6, reserved);
		break;
	}
	case MNG_KVM_TOUCH:
	{
		int r = 0;
		InterlockedExchange(&g_frameWake, 1);

		if (block[4] == 1) // Version 1 touch structure (Very simple)
		{
			unsigned int flags = (unsigned int)ntohl(((unsigned int *)(block + 6))[0]);

			// Get positions and scale correctly
			unsigned short x = (unsigned short)(ntohs(((unsigned short *)(block + 10))[0])) * 1024 / (unsigned short)SCALING_FACTOR;
			unsigned short y = (unsigned short)(ntohs(((unsigned short *)(block + 12))[0])) * 1024 / (unsigned short)SCALING_FACTOR;

			// Add relative display position
			x += (unsigned short)fabs((double)(SCREEN_X - VSCREEN_X));
			y += (unsigned short)fabs((double)(SCREEN_Y - VSCREEN_Y));

			// Scale back to the virtual screen
			x = (unsigned short)(((double)x * ((double)SCREEN_WIDTH / (double)VSCREEN_WIDTH)) * (double)65535);
			y = (unsigned short)(((double)y * ((double)SCREEN_HEIGHT / (double)VSCREEN_HEIGHT)) * (double)65535);

			r = TouchAction1(block[5], flags, x, y);
		}
		else if (block[4] == 2) // Version 2 touch structure array
		{
			r = TouchAction2(block + 5, size - 5, SCALING_FACTOR);
		}

		if (r == 1)
		{
			// Reset touch
			char buffer[4];
			((unsigned short *)buffer)[0] = (unsigned short)htons((unsigned short)MNG_KVM_TOUCH); // Write the type
			((unsigned short *)buffer)[1] = (unsigned short)htons((unsigned short)4);			  // Write the size

			writeHandler((char *)buffer, 4, reserved);
		}
		break;
	}
	case MNG_KVM_GET_DISPLAYS:
	{
		kvm_send_display_list(writeHandler, reserved);
		break;
	}
	case MNG_KVM_SET_DISPLAY:
	{
		// Set the display
		int x = 0;
		if (size < 6)
			break;
		x = (unsigned short)ntohs(((unsigned short *)(block + 4))[0]);
		if (x == 65535)
			SCREEN_SEL_TARGET = 0;
		else
			SCREEN_SEL_TARGET = x;
		InterlockedExchange(&g_frameWake, 1);
		break;
	}
	}
	return size;
}

typedef struct kvm_data_handler
{
	ILibKVM_WriteHandler handler;
	void *reserved;
	int len;
	char buffer[];
} kvm_data_handler;

// Console mode gets the viewer's data as the stream hands it over, and the caller does not keep what was not used.
// So a command split over two writes waits here for its rest. Any command fits, its size field is 16 bit.
static char kvmConsoleInput[65536];
static int kvmConsoleInputLen = 0;

// Feed network data into the KVM. Return the number of bytes consumed, which is all of it.
// This method consumes as many input commands as it can and keeps the start of an incomplete one.
int kvm_relay_feeddata(char *buf, int len, ILibKVM_WriteHandler writeHandler, void *reserved)
{
	if (gChildProcess != NULL)
	{
		if (len >= 2 && ntohs(((unsigned short *)buf)[0]) == MNG_CTRLALTDEL)
		{
			HANDLE ht = CreateThread(NULL, 0, kvm_ctrlaltdel, 0, 0, 0);
			if (ht != NULL)
				CloseHandle(ht);
		}
		ILibProcessPipe_Process_WriteStdIn(gChildProcess, buf, len, ILibTransport_MemoryOwnership_USER);
		ILibRemoteLogging_printf(ILibChainGetLogger(gILibChain), ILibRemoteLogging_Modules_Microstack_Generic, ILibRemoteLogging_Flags_VerbosityLevel_2, "KVM [Master]: Write Input [Type = %u]", ntohs(((unsigned short *)buf)[0]));
		return len;
	}
	else if (kvmConsoleMode)
	{
		int len2, ptr, take, used = 0;
		while (used < len)
		{
			// An incomplete command is shorter than the buffer, so there is always room for more
			take = len - used;
			if (take > (int)sizeof(kvmConsoleInput) - kvmConsoleInputLen) { take = (int)sizeof(kvmConsoleInput) - kvmConsoleInputLen; }
			memcpy(kvmConsoleInput + kvmConsoleInputLen, buf + used, (size_t)take);
			kvmConsoleInputLen += take;
			used += take;
			ptr = 0;
			while (ptr < kvmConsoleInputLen && (len2 = kvm_server_inputdata(kvmConsoleInput + ptr, kvmConsoleInputLen - ptr, writeHandler, reserved)) != 0) { ptr += len2; }
			if (ptr > 0 && ptr < kvmConsoleInputLen) { memmove(kvmConsoleInput, kvmConsoleInput + ptr, (size_t)(kvmConsoleInputLen - ptr)); }
			kvmConsoleInputLen -= ptr;
		}
		return len;
	}
	// Service mode without a slave: the session gave up or is ending. The input is dropped, it must never be handled in the service's own process
	return len;
}

// Set the KVM pause state
void kvm_pause(int pause)
{
	// KVMDEBUG("kvm_pause", pause);
	if (gChildProcess == NULL)
	{
		g_pause = pause;
	}
	else
	{
		if (pause == 0)
		{
			KVMDEBUG2("RESUME: KVM");
			ILibProcessPipe_Pipe_Resume(ILibProcessPipe_Process_GetStdOut(gChildProcess));
		}
		else
		{
			KVMDEBUG2("PAUSE: KVM");
			ILibProcessPipe_Pipe_Pause(ILibProcessPipe_Process_GetStdOut(gChildProcess));
		}
	}
}

void kvm_server_SetResolution(ILibKVM_WriteHandler writeHandler, void *reserved)
{
	char buffer[8];

	KVMDEBUG("kvm_server_SetResolution", 0);

	// Every display, resolution or desktop change starts a new duplication on the next frame
	dxgi_capture_release();

	// Setup scaling
	SCALING_FACTOR = SCALING_FACTOR_NEW;
	SCALED_WIDTH = (SCREEN_WIDTH * SCALING_FACTOR) / 1024;
	SCALED_HEIGHT = (SCREEN_HEIGHT * SCALING_FACTOR) / 1024;

	// A new table of stale tiles, so the next pass sends the whole screen
	tile_info_alloc();

	((unsigned short *)buffer)[0] = (unsigned short)htons((unsigned short)MNG_KVM_SCREEN); // Write the type
	((unsigned short *)buffer)[1] = (unsigned short)htons((unsigned short)8);			   // Write the size
	((unsigned short *)buffer)[2] = (unsigned short)htons((unsigned short)SCALED_WIDTH);   // X position
	((unsigned short *)buffer)[3] = (unsigned short)htons((unsigned short)SCALED_HEIGHT);  // Y position

	writeHandler((char *)buffer, 8, reserved);
}

#define BUFSIZE 65535
#ifdef _WINSERVICE
DWORD WINAPI kvm_mainloopinput_ex(LPVOID Param)
{
	int ptr = 0;
	int ptr2 = 0;
	int len = 0;
	// The size field of a command is 16 bit, so this holds any command. With 30000 bytes a larger one never completed and the KVM shut down.
	static char pchRequest2[65536];
	BOOL fSuccess = FALSE;
	DWORD cbBytesRead = 0;
	ILibKVM_WriteHandler writeHandler = (ILibKVM_WriteHandler)((void **)Param)[0];
	void *reserved = ((void **)Param)[1];

	KVMDEBUG("kvm_mainloopinput / start", (int)GetCurrentThreadId());

	ILibRemoteLogging_printf(gKVMRemoteLogging, ILibRemoteLogging_Modules_Agent_KVM, ILibRemoteLogging_Flags_VerbosityLevel_1, "KVM [SLAVE]: (mainloopinput) Starting...");

	while (!g_shutdown)
	{
		fSuccess = ReadFile(hStdIn, pchRequest2 + len, (DWORD)(sizeof(pchRequest2) - len), &cbBytesRead, NULL);
		if (!fSuccess || cbBytesRead == 0 || g_shutdown)
		{
			ILibRemoteLogging_printf(gKVMRemoteLogging, ILibRemoteLogging_Modules_Agent_KVM, ILibRemoteLogging_Flags_VerbosityLevel_1, "KVM [SLAVE]: fSuccess/%d  cbBytesRead/%d  g_shutdown/%d", fSuccess, cbBytesRead, g_shutdown);
			KVMDEBUG("ReadFile() failed", 0); /*ILIBMESSAGE("KVMBREAK-K1\r\n");*/
			g_shutdown = 1;
			break;
		}
		len += cbBytesRead;
		ptr = 0;
		while (ptr < len && (ptr2 = kvm_server_inputdata((char *)pchRequest2 + ptr, len - ptr, writeHandler, reserved)) != 0)
		{
			ptr += ptr2;
		}
		// A command split over two reads stays in the buffer, moved to its start. Left in place, each one made the buffer fuller until the KVM shut down.
		if (ptr > 0 && ptr < len) { memmove(pchRequest2, pchRequest2 + ptr, (size_t)(len - ptr)); }
		len -= ptr;
	}
	ILibRemoteLogging_printf(gKVMRemoteLogging, ILibRemoteLogging_Modules_Agent_KVM, ILibRemoteLogging_Flags_VerbosityLevel_1, "KVM [SLAVE]: (mainloopinput) Exiting...");
	ILibRemoteLogging_Destroy(gKVMRemoteLogging);
	gKVMRemoteLogging = NULL;

	KVMDEBUG("kvm_mainloopinput / end", (int)GetCurrentThreadId());

	return 0;
}

DWORD WINAPI kvm_mainloopinput(LPVOID Param)
{
	DWORD ret = 0;
	if (((int *)&(((void **)Param)[3]))[0] == 1)
	{
		ILib_DumpEnabledContext winException;
		__try
		{
			ret = kvm_mainloopinput_ex(Param);
		}
		__except (ILib_WindowsExceptionFilterEx(GetExceptionCode(), GetExceptionInformation(), &winException))
		{
			ILib_WindowsExceptionDebugEx(&winException);
		}
	}
	else
	{
		ret = kvm_mainloopinput_ex(Param);
	}
	return (ret);
}
#endif

// This is the main KVM pooling loop. It will look at the display and see if any changes occur. [Runs as daemon if Windows Service]
// Sends what the cursor hook queued, but keeps only the latest cursor position for the next frame, which uses it to draw the cursor
static void kvm_send_pending(ILibKVM_WriteHandler writeHandler, void *reserved, long *pendingMove, int sentHideCursor)
{
	char *tmoBuffer;
	while ((tmoBuffer = ILibQueue_DeQueue(gPendingPackets)) != NULL)
	{
		if (ntohs(((unsigned short *)tmoBuffer)[0]) == MNG_KVM_MOUSE_MOVE)
		{
			if (SCREEN_SEL_TARGET == 0)
			{
				pendingMove[0] = 1;
				pendingMove[1] = ((long *)tmoBuffer)[1] - VSCREEN_X;
				pendingMove[2] = ((long *)tmoBuffer)[2] - VSCREEN_Y;
			}
			else if (((long *)tmoBuffer)[1] >= SCREEN_X && ((long *)tmoBuffer)[1] <= (SCREEN_X + SCREEN_WIDTH) &&
				((long *)tmoBuffer)[2] >= SCREEN_Y && ((long *)tmoBuffer)[2] <= (SCREEN_Y + SCREEN_HEIGHT))
			{
				pendingMove[0] = 1;
				pendingMove[1] = ((long *)tmoBuffer)[1] - SCREEN_X;
				pendingMove[2] = ((long *)tmoBuffer)[2] - SCREEN_Y;
			}
		}
		else if (ntohs(((unsigned short *)tmoBuffer)[0]) != MNG_KVM_MOUSE_CURSOR || sentHideCursor == 0)
		{
			writeHandler(tmoBuffer, (int)ILibMemory_Size(tmoBuffer), reserved);
		}
		ILibMemory_Free(tmoBuffer);
	}
}

DWORD WINAPI kvm_server_mainloop_ex(LPVOID parm)
{
	// long cur_timestamp = 0;
	// long prev_timestamp = 0;
	// long time_diff = 50;
	long long tilesize;
	int height = 0;
	void *buf, *desktop;
	long long desktopsize;
	int row, col;
	ILibKVM_WriteHandler writeHandler = (ILibKVM_WriteHandler)((void **)parm)[0];
	void *reserved = ((void **)parm)[1];
	char *tmoBuffer;
	long mouseMove[3] = {0, 0, 0};
	long pendingMove[3] = {0, 0, 0};
	int sentHideCursor = 0;
	long long captureFailedSince = 0;

	gPendingPackets = ILibQueue_Create();
	KVM_InitMouseCursors(gPendingPackets);

#ifdef _WINSERVICE
	if (!kvmConsoleMode)
	{
		gKVMRemoteLogging = ILibRemoteLogging_Create(NULL);
		ILibRemoteLogging_SetRawForward(gKVMRemoteLogging, sizeof(KVMDebugLog), kvm_slave_OnRawForwardLog);
		ILibRemoteLogging_printf(gKVMRemoteLogging, ILibRemoteLogging_Modules_Agent_KVM, ILibRemoteLogging_Flags_VerbosityLevel_1, "KVM [SLAVE]: Child Processing Running...");
	}
#endif

	// This basic lock will prevent 2 thread from running at the same time. Gives time for the first one to fully exit.
	while (ThreadRunning != 0 && height < 200)
	{
		height++;
		Sleep(50);
	}
	if (height >= 200 && ThreadRunning != 0)
		return 0;
	ThreadRunning = 1;
	g_shutdown = 0;

	g_pause = 0;
	g_remotepause = ((int *)&(((void **)parm)[2]))[0];

	KVMDEBUG("kvm_server_mainloop / start1", (int)GetCurrentThreadId());

#ifdef _WINSERVICE
	if (!kvmConsoleMode)
	{
		hStdOut = GetStdHandle(STD_OUTPUT_HANDLE);
		hStdIn = GetStdHandle(STD_INPUT_HANDLE);
	}
#endif

	KVMDEBUG("kvm_server_mainloop / start2", (int)GetCurrentThreadId());

	if (!initialize_gdiplus())
	{
#ifdef _WINSERVICE
		if (!kvmConsoleMode)
		{
			ILibRemoteLogging_printf(gKVMRemoteLogging, ILibRemoteLogging_Modules_Agent_KVM, ILibRemoteLogging_Flags_VerbosityLevel_1, "KVM [SLAVE]: initialize_gdiplus() failed");
		}
#endif
		KVMDEBUG("kvm_server_mainloop / initialize_gdiplus failed", (int)GetCurrentThreadId());
		return 0;
	}
#ifdef _WINSERVICE
	if (!kvmConsoleMode)
	{
		ILibRemoteLogging_printf(gKVMRemoteLogging, ILibRemoteLogging_Modules_Agent_KVM, ILibRemoteLogging_Flags_VerbosityLevel_1, "KVM [SLAVE]: initialize_gdiplus() SUCCESS");
	}
#endif
	kvm_server_SetResolution(writeHandler, reserved);

#ifdef _WINSERVICE
	if (!kvmConsoleMode)
	{
		g_shutdown = 0;
		kvmthread = CreateThread(NULL, 0, kvm_mainloopinput, parm, 0, 0);
		CloseHandle(kvmthread);
	}
#endif

	// Send the list of displays
	kvm_send_display_list(writeHandler, reserved);

	Sleep(100); // Pausing here seems to fix connection issues, especially with WebRTC. TODO: Investigate why.
	KVMDEBUG("kvm_server_mainloop / start3", (int)GetCurrentThreadId());

	LARGE_INTEGER frameFreq, frameNow;
	long long frameDeadline, frameMinIdle, frameNormal, stillSince;
	int period, wake, moved, stillMs;
	POINT cursorNow = { 0, 0 }, cursorLast = { 0, 0 };
	LASTINPUTINFO lastInput = { sizeof(LASTINPUTINFO), 0 };
	DWORD lastInputTick = 0;
	QueryPerformanceFrequency(&frameFreq);
	QueryPerformanceCounter(&frameNow);
	frameDeadline = frameNow.QuadPart;
	stillSince = frameNow.QuadPart;

	// Loop and send only when a tile changes.
	while (!g_shutdown)
	{
		KVMDEBUG("kvm_server_mainloop / loop1", (int)GetCurrentThreadId());

		CheckDesktopSwitch(1, writeHandler, reserved);
		if (g_shutdown)
			break;

		// Enter Alertable State, so we can dispatch any packets if necessary.
		// We are doing it here, in case we need to merge any data with the bitmaps
		SleepEx(0, TRUE);
		kvm_send_pending(writeHandler, reserved, pendingMove, sentHideCursor);
		mouseMove[0] = pendingMove[0];
		mouseMove[1] = pendingMove[1];
		mouseMove[2] = pendingMove[2];
		pendingMove[0] = 0;
		if (mouseMove[0] == 0 && (gRemoteMouseRenderDefault != 0 || gRemoteMouseMoved == 0))
		{
			mouseMove[0] = 1;
			CURSORINFO info = {0};
			info.cbSize = sizeof(info);
			GetCursorInfo(&info);

			if (SCREEN_SEL_TARGET == 0)
			{
				mouseMove[1] = info.ptScreenPos.x - VSCREEN_X;
				mouseMove[2] = info.ptScreenPos.y - VSCREEN_Y;
			}
			else
			{
				mouseMove[1] = info.ptScreenPos.x - SCREEN_X;
				mouseMove[2] = info.ptScreenPos.y - SCREEN_Y;
			}
		}
		if (mouseMove[0] != 0)
		{
			if (sentHideCursor == 0)
			{
				sentHideCursor = 1;
				char tmpBuffer[5];
				((unsigned short *)tmpBuffer)[0] = (unsigned short)htons((unsigned short)MNG_KVM_MOUSE_CURSOR); // Write the type
				((unsigned short *)tmpBuffer)[1] = (unsigned short)htons((unsigned short)5);					// Write the size
				tmpBuffer[4] = (char)KVM_MouseCursor_NONE;														// Cursor Type
				writeHandler(tmpBuffer, 5, reserved);
			}
		}
		else
		{
			if (sentHideCursor != 0)
			{
				sentHideCursor = 0;
				char tmpBuffer[5];
				((unsigned short *)tmpBuffer)[0] = (unsigned short)htons((unsigned short)MNG_KVM_MOUSE_CURSOR); // Write the type
				((unsigned short *)tmpBuffer)[1] = (unsigned short)htons((unsigned short)5);					// Write the size
				tmpBuffer[4] = (char)gCurrentCursor;															// Cursor Type
				writeHandler(tmpBuffer, 5, reserved);
			}
		}

		// Scan the desktop
		if (get_desktop_buffer(&desktop, &desktopsize, mouseMove) == 1 || desktop == NULL)
		{
#ifdef _WINSERVICE
			if (!kvmConsoleMode)
			{
				ILibRemoteLogging_printf(gKVMRemoteLogging, ILibRemoteLogging_Modules_Agent_KVM, ILibRemoteLogging_Flags_VerbosityLevel_1, "KVM [SLAVE]: get_desktop_buffer() failed");
			}
#endif
			// Capture fails while a remote session is disconnected or switching desktops, so retry for a while
			// instead of exiting right away, the master would only start us again in the same session.
			if (captureFailedSince == 0) { captureFailedSince = ILibGetUptime(); }
			if (ILibGetUptime() - captureFailedSince > 5000)
			{
				KVMDEBUG("get_desktop_buffer() failed, shutting down", (int)GetCurrentThreadId());
				g_shutdown = 1;
			}
		}
		else
		{
			captureFailedSince = 0;
			if (tile_start_pass(desktop) > 0) { QueryPerformanceCounter(&frameNow); stillSince = frameNow.QuadPart; }
			for (row = 0; row < TILE_HEIGHT_COUNT; row++)
			{
				for (col = 0; col < TILE_WIDTH_COUNT; col++)
				{
					while (!g_shutdown && (g_pause))
					{
						Sleep(50); /*printf(".");*/
					} // If the socket is in pause state, wait here. //ToDo: YLIAN!!!!

					if (g_shutdown || SCALING_FACTOR != SCALING_FACTOR_NEW)
					{
						break;
					}

					get_tile_at(&buf, &tilesize, desktop, row, col);
					if (buf && !g_shutdown)
					{
						KVMDEBUG2("Writing JPEG: %llu bytes", tilesize);
						switch (writeHandler((char *)buf, (int)tilesize, reserved))
						{
						case ILibTransport_DoneState_INCOMPLETE:
							g_pause = 1;
							ILibRemoteLogging_printf(ILibChainGetLogger(gILibChain), ILibRemoteLogging_Modules_Agent_KVM, ILibRemoteLogging_Flags_VerbosityLevel_2, "Agent KVM: KVM PAUSE");
							KVMDEBUG2("JPEG WRITE resulted in PAUSE");
							break;
						case ILibTransport_DoneState_ERROR:
							g_shutdown = 1;
							KVMDEBUG2("JPEG WRITE resulted in ERROR");
							break;
						}
						free(buf);
					}
				}
			}

			KVMDEBUG("kvm_server_mainloop / loop2", (int)GetCurrentThreadId());

			// The capture buffer is kept across frames and freed in teardown_gdiplus()
			desktop = NULL;
			desktopsize = 0;
		}

		KVMDEBUG("kvm_server_mainloop / loop3", (int)GetCurrentThreadId());

		// A GDI capture costs the same whether the screen changed or not, so the period grows on a still screen.
		// DXGI needs none of this, it reports an unchanged screen without copying it.
		period = FRAME_RATE_TIMER;
		if (tile_capture_is_gdi())
		{
			// The steps go by how long the screen has been still, not by frames, so every frame timer reaches the cap after KVM_STILL_RAMP
			QueryPerformanceCounter(&frameNow);
			stillMs = (int)((frameNow.QuadPart - stillSince) * 1000 / frameFreq.QuadPart);
			if (stillMs >= KVM_STILL_RAMP) { period = KVM_STILL_PERIOD; }
			else if (stillMs >= KVM_STILL_RAMP / 2) { period *= 4; }
			else if (stillMs >= KVM_STILL_RAMP / 4) { period *= 2; }
			if (stillMs < KVM_STILL_RAMP && period > KVM_STILL_RAMP - stillMs) { period = KVM_STILL_RAMP - stillMs; }
			if (period > KVM_STILL_PERIOD) { period = KVM_STILL_PERIOD; }
			if (period < FRAME_RATE_TIMER) { period = FRAME_RATE_TIMER; }
		}

		// The frame timer is the frame period, so the work of this frame comes off the wait and a late Sleep() is made up in the next frame.
		// At least a quarter of the timer is always slept, for a machine where the work alone takes longer than the timer.
		QueryPerformanceCounter(&frameNow);
		frameNormal = frameDeadline + (long long)FRAME_RATE_TIMER * frameFreq.QuadPart / 1000;
		frameDeadline += (long long)period * frameFreq.QuadPart / 1000;
		frameMinIdle = frameNow.QuadPart + (long long)(FRAME_RATE_TIMER / 4) * frameFreq.QuadPart / 1000;
		if (frameDeadline < frameMinIdle) { frameDeadline = frameMinIdle; }
		if (frameNormal < frameMinIdle) { frameNormal = frameMinIdle; }
		do
		{
			// Only what changes the picture ends the long wait: a viewer command that does, or a key, a click or the wheel at the machine
			wake = (InterlockedExchange(&g_frameWake, 0) != 0);
			if (GetLastInputInfo(&lastInput) && lastInput.dwTime != lastInputTick)
			{
				lastInputTick = lastInput.dwTime;
				// Input with the cursor where it was is a key, a click or the wheel. A mouse that only moved changes nothing,
				// unless a button is down or the cursor is drawn into the frame.
				moved = (GetCursorPos(&cursorNow) && (cursorNow.x != cursorLast.x || cursorNow.y != cursorLast.y));
				cursorLast = cursorNow;
				if (!moved || mouseMove[0] != 0 || ((GetAsyncKeyState(VK_LBUTTON) | GetAsyncKeyState(VK_RBUTTON) | GetAsyncKeyState(VK_MBUTTON)) & 0x8000) != 0) { wake = 1; }
			}
			if (wake)
			{
				QueryPerformanceCounter(&frameNow);
				stillSince = frameNow.QuadPart;
				if (frameDeadline > frameNormal) { frameDeadline = frameNormal; }
			}
			QueryPerformanceCounter(&frameNow);
			height = (int)((frameDeadline - frameNow.QuadPart) * 1000 / frameFreq.QuadPart);
			// An APC from the cursor hook ends the sleep, so a new cursor shape goes out now and not with the next frame
			if (height > 0) { SleepEx(height > 50 ? 50 : height, TRUE); }
			SleepEx(0, TRUE);
			kvm_send_pending(writeHandler, reserved, pendingMove, sentHideCursor);
		} while (!g_shutdown && height > 0);
	}

	KVMDEBUG("kvm_server_mainloop / end3", (int)GetCurrentThreadId());
	KVMDEBUG("kvm_server_mainloop / end2", (int)GetCurrentThreadId());

	tile_info_free();
	KVMDEBUG("kvm_server_mainloop / end1", (int)GetCurrentThreadId());
	teardown_gdiplus();

	KVMDEBUG("kvm_server_mainloop / end", (int)GetCurrentThreadId());

	KVM_UnInitMouseCursors();

	while ((tmoBuffer = ILibQueue_DeQueue(gPendingPackets)) != NULL)
	{
		ILibMemory_Free(tmoBuffer);
	}
	ILibQueue_Destroy(gPendingPackets);

	ILibRemoteLogging_printf(gKVMRemoteLogging, ILibRemoteLogging_Modules_Agent_KVM, ILibRemoteLogging_Flags_VerbosityLevel_1, "KVM [SLAVE]: Process Exiting...");

	ThreadRunning = 0;
	free(parm);
	return 0;
}

DWORD WINAPI kvm_server_mainloop(LPVOID parm)
{
	DWORD ret = 0;
	if (((int *)&(((void **)parm)[3]))[0] == 1)
	{
		// Enable Core Dump in KVM Child
		ILib_DumpEnabledContext winException;
		WCHAR str[_MAX_PATH];
		DWORD strLen;
		if ((strLen = GetModuleFileNameW(NULL, str, _MAX_PATH)) > 5)
		{
			str[strLen - 4] = 0;														  // We're going to convert .exe to _kvm.dmp
			g_ILibCrashDump_path = ILibMemory_Allocate((strLen * 2) + 10, 0, NULL, NULL); // Add enough space to add '.dmp' to the end of the path
			swprintf_s((wchar_t *)g_ILibCrashDump_path, strLen + 5, L"%s_kvm.dmp", str);
			ILibCriticalLogFilename = "KVMSlave.log";
		}

		__try
		{
			ret = kvm_server_mainloop_ex(parm);
		}
		__except (ILib_WindowsExceptionFilterEx(GetExceptionCode(), GetExceptionInformation(), &winException))
		{
			ILib_WindowsExceptionDebugEx(&winException);
		}
	}
	else
	{
		// Core Dump not enabled in KVM Child
		ret = kvm_server_mainloop_ex(parm);
	}
	return (ret);
}

#ifdef _WINSERVICE
// Only crashes count: on a desktop switch the slave exits with 0 and is restarted with the other token, which can happen often.
// A clean exit, or a slave that ran long enough, starts the count again, so only a slave that keeps crashing ends the session.
static int kvm_relay_should_restart(int exitCode)
{
	if (exitCode == 0 || (g_lastKvmSpawn != 0 && ILibGetUptime() - g_lastKvmSpawn >= KVM_RESTART_RESET_MS)) { g_restartcount = 0; }
	if (exitCode == 0) { return 1; }
	if (g_restartcount >= KVM_RESTART_MAX_BURST) { return 0; }
	g_restartcount++;
	return 1;
}

void kvm_relay_ExitHandler(ILibProcessPipe_Process sender, int exitCode, void *user)
{
	ILibKVM_WriteHandler writeHandler = (ILibKVM_WriteHandler)((void **)user)[0];
	void *reserved = ((void **)user)[1];
	void *pipeMgr = ((void **)user)[2];
	char *exePath = (char *)((void **)user)[3];

	ILibRemoteLogging_printf(ILibChainGetLogger(gILibChain), ILibRemoteLogging_Modules_Agent_KVM, ILibRemoteLogging_Flags_VerbosityLevel_1, "Agent KVM: KVM Child Process(%d) [EXITED] code 0x%08X", g_slavekvm, (unsigned int)exitCode);

	if (g_shutdown == 0 && kvm_relay_should_restart(exitCode))
	{
		kvm_relay_restart(1, pipeMgr, exePath, writeHandler, reserved);
	}
	else
	{
		ILibRemoteLogging_printf(ILibChainGetLogger(gILibChain), ILibRemoteLogging_Modules_Agent_KVM, ILibRemoteLogging_Flags_VerbosityLevel_1, "Agent KVM: g_restartcount = %d, aborting", g_restartcount);
		// ILibProcessPipe frees the process object after this handler. Left in gChildProcess, the viewer's disconnect used it in kvm_pause() and crashed the service
		if (gChildProcess == sender) { gChildProcess = NULL; }
		if (g_shutdown == 0)
		{
			// The slave keeps crashing. The viewer gets the reason and its stream is ended, a still picture without a word looks like a hang
			char msg[] = "KVM Child process keeps exiting unexpectedly, the session is ended";
			char buffer[128];
			((unsigned short *)buffer)[0] = (unsigned short)htons((unsigned short)MNG_ERROR);	  // Write the type
			((unsigned short *)buffer)[1] = (unsigned short)htons((unsigned short)(sizeof(msg) + 3)); // Write the size
			memcpy_s(buffer + 4, sizeof(buffer) - 4, msg, sizeof(msg) - 1);
			writeHandler(buffer, (int)sizeof(msg) + 3, reserved);
			writeHandler(NULL, 0, reserved);
		}
	}
}

void kvm_relay_StdOutHandler(ILibProcessPipe_Process sender, char *buffer, size_t bufferLen, size_t *bytesConsumed, void *user)
{
	unsigned short size = 0;
	UNREFERENCED_PARAMETER(sender);
	ILibKVM_WriteHandler writeHandler = (ILibKVM_WriteHandler)((void **)user)[0];
	void *reserved = ((void **)user)[1];

	if (bufferLen > 4)
	{
		if (ntohs(((unsigned short *)(buffer))[0]) > 1000)
		{
			KVMDEBUG2("Invalid KVM Command received: %u", ntohs(((unsigned short *)(buffer))[0]));
		}
		if (ntohs(((unsigned short *)(buffer))[0]) == (unsigned short)MNG_JUMBO)
		{
			if (bufferLen > 8)
			{
				if (bufferLen >= (size_t)(8 + (int)ntohl(((unsigned int *)(buffer))[1])))
				{
					*bytesConsumed = 8 + (int)ntohl(((unsigned int *)(buffer))[1]);
					KVMDEBUG2("Jumbo Packet received of size: %llu (bufferLen=%llu)", *bytesConsumed, bufferLen);

					writeHandler(buffer, (int)*bytesConsumed, reserved);
					return;
				}
			}
			KVMDEBUG2("Accumulate => JUMBO: [%llu bytes] bufferLen=%llu ", (size_t)(8 + (int)ntohl(((unsigned int *)(buffer))[1])), bufferLen);
		}
		else
		{
			size = ntohs(((unsigned short *)(buffer))[1]);
			if (size <= bufferLen)
			{
				KVMDEBUG2("KVM Command: [%u: %llu bytes]", ntohs(((unsigned short *)(buffer))[0]), size);
				*bytesConsumed = size;
				writeHandler(buffer, size, reserved);
				return;
			}
			KVMDEBUG2("Accumulate => KVM Command: [%u: %d bytes] bufferLen=%llu ", ntohs(((unsigned short *)(buffer))[0]), bufferLen);
		}
	}
	*bytesConsumed = 0;
}
void kvm_relay_StdErrHandler(ILibProcessPipe_Process sender, char *buffer, size_t bufferLen, size_t *bytesConsumed, void *user)
{
	KVMDebugLog *log = (KVMDebugLog *)buffer;

	UNREFERENCED_PARAMETER(sender);
	UNREFERENCED_PARAMETER(user);

	if (bufferLen < sizeof(KVMDebugLog) || bufferLen < log->length)
	{
		*bytesConsumed = 0;
		return;
	}
	*bytesConsumed = log->length;
	// ILibRemoteLogging_printf(ILibChainGetLogger(gILibChain), (ILibRemoteLogging_Modules)log->logType, (ILibRemoteLogging_Flags)log->logFlags, "%s", log->logData);
	ILibRemoteLogging_printf(ILibChainGetLogger(gILibChain), ILibRemoteLogging_Modules_Microstack_Generic, (ILibRemoteLogging_Flags)log->logFlags, "%s", log->logData);
}

int kvm_relay_restart(int paused, void *pipeMgr, char *exePath, ILibKVM_WriteHandler writeHandler, void *reserved)
{
	char *parms0[] = {" -kvm0", g_ILibCrashDump_path != NULL ? "-coredump" : NULL, NULL, NULL};
	char *parms1[] = {" -kvm1", g_ILibCrashDump_path != NULL ? "-coredump" : NULL, NULL, NULL};
	void **user = (void **)ILibMemory_Allocate(4 * sizeof(void *), 0, NULL, NULL);

	if (parms0[1] == NULL)
	{
		parms0[1] = (gRemoteMouseRenderDefault != 0 ? "-remotecursor" : NULL);
		parms1[1] = (gRemoteMouseRenderDefault != 0 ? "-remotecursor" : NULL);
	}
	else
	{
		parms0[2] = (gRemoteMouseRenderDefault != 0 ? "-remotecursor" : NULL);
		parms1[2] = (gRemoteMouseRenderDefault != 0 ? "-remotecursor" : NULL);
	}

	user[0] = writeHandler;
	user[1] = reserved;
	user[2] = pipeMgr;
	user[3] = exePath;

	KVMDEBUG("kvm_relay_restart / start", paused);

	// If we are re-launching the child process, wait a bit. The computer may be switching desktop, etc.
	if (paused == 0)
		Sleep(500);
	if (gProcessSpawnType == ILibProcessPipe_SpawnTypes_SPECIFIED_USER && gProcessTSID < 0)
	{
		gProcessSpawnType = ILibProcessPipe_SpawnTypes_USER;
	}

	ILibRemoteLogging_printf(ILibChainGetLogger(gILibChain), ILibRemoteLogging_Modules_Agent_KVM, ILibRemoteLogging_Flags_VerbosityLevel_1, "KVM [Master]: Spawning Slave as %s", gProcessSpawnType == ILibProcessPipe_SpawnTypes_USER ? "USER" : "WIN_LOGON");
	gChildProcess = ILibProcessPipe_Manager_SpawnProcessEx3(pipeMgr, exePath, paused == 0 ? parms0 : parms1, gProcessSpawnType, (void *)(ULONG_PTR)gProcessTSID, 0);
	g_lastKvmSpawn = ILibGetUptime();
	gProcessSpawnType = (gProcessSpawnType == ILibProcessPipe_SpawnTypes_SPECIFIED_USER || gProcessSpawnType == ILibProcessPipe_SpawnTypes_USER) ? ILibProcessPipe_SpawnTypes_WINLOGON : (gProcessTSID < 0 ? ILibProcessPipe_SpawnTypes_USER : ILibProcessPipe_SpawnTypes_SPECIFIED_USER);

	g_slavekvm = ILibProcessPipe_Process_GetPID(gChildProcess);
	char tmp[255];
	sprintf_s(tmp, sizeof(tmp), "Child KVM (pid: %d)", g_slavekvm);
	ILibProcessPipe_Process_ResetMetadata(gChildProcess, tmp);

	ILibProcessPipe_Process_AddHandlers(gChildProcess, 65535, &kvm_relay_ExitHandler, &kvm_relay_StdOutHandler, &kvm_relay_StdErrHandler, NULL, user);

	KVMDEBUG("kvm_relay_restart() launched child process", g_slavekvm);

	// Run the relay
	g_shutdown = 0;
	KVMDEBUG("kvm_relay_restart / end", (int)(uintptr_t)kvmthread);

	return 1;
}
#endif

// Setup the KVM session. Return 1 if ok, 0 if it could not be setup.
int kvm_relay_setup(char *exePath, void *processPipeMgr, ILibKVM_WriteHandler writeHandler, void *reserved, int tsid)
{
	if (processPipeMgr != NULL)
	{
#ifdef _WINSERVICE
		if (ThreadRunning == 1 && g_shutdown == 0)
		{
			KVMDEBUG("kvm_relay_setup() session already exists", 0);
			return 0;
		}
		g_restartcount = 0;
		gProcessSpawnType = ILibProcessPipe_SpawnTypes_SPECIFIED_USER;
		gProcessTSID = tsid;
		KVMDEBUG("kvm_relay_setup() session starting", 0);
		return kvm_relay_restart(1, processPipeMgr, exePath, writeHandler, reserved);
#else
		return (0);
#endif
	}
	else
	{
		// if (kvmthread != NULL && g_shutdown == 0) return 0;
		void **parms = (void **)ILibMemory_Allocate((2 * sizeof(void *)) + sizeof(int), 0, NULL, NULL);
		parms[0] = writeHandler;
		parms[1] = reserved;
		((int *)(&parms[2]))[0] = 1;
		kvmConsoleMode = 1;

		if (ThreadRunning == 1 && g_shutdown == 0)
		{
			KVMDEBUG("kvm_relay_setup() session already exists", 0);
			free(parms);
			return 0;
		}
		// A new session does not continue a command the last one left unfinished
		kvmConsoleInputLen = 0;
		kvmthread = CreateThread(NULL, 0, kvm_server_mainloop, (void *)parms, 0, 0);
		if (kvmthread != 0)
		{
			CloseHandle(kvmthread);
		}
		return 1;
	}
}

// Force a KVM reset & refresh
void kvm_relay_reset(ILibKVM_WriteHandler writeHandler, void *reserved)
{
	char buffer[4];
	KVMDEBUG("kvm_relay_reset", 0);
	((unsigned short *)buffer)[0] = (unsigned short)htons((unsigned short)MNG_KVM_REFRESH); // Write the type
	((unsigned short *)buffer)[1] = (unsigned short)htons((unsigned short)4);				// Write the size
	kvm_relay_feeddata(buffer, 4, writeHandler, reserved);
}

// Clean up the KVM session.
void kvm_cleanup()
{
	// ILIBMESSAGE("KVMBREAK-CLEAN\r\n");
	KVMDEBUG("kvm_cleanup", 0);
	g_shutdown = 1;
	if (gChildProcess != NULL)
	{
		ILibRemoteLogging_printf(ILibChainGetLogger(gILibChain), ILibRemoteLogging_Modules_Agent_KVM, ILibRemoteLogging_Flags_VerbosityLevel_1, "KVM.c/kvm_cleanup: Attempting to kill child process");
		ILibProcessPipe_Process_SoftKill(gChildProcess);
		gChildProcess = NULL;
	}
	else
	{
		ILibRemoteLogging_printf(ILibChainGetLogger(gILibChain), ILibRemoteLogging_Modules_Agent_KVM, ILibRemoteLogging_Flags_VerbosityLevel_1, "KVM.c/kvm_cleanup: gChildProcess = NULL");
	}
}

#endif