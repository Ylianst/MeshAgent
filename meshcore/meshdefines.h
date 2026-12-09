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

#if !defined(__MeshDefines__)
#define __MeshDefines__

#define MESH_AGENT_PORT 16990					 //!< Default Mesh Agent Port
#define MESH_AGENT_STUN_PORT 16991				 //!< Default Mesh Agent STUN Port
#define MESH_AGENT_VERSION 1					 //!< Used for self-update system.

typedef enum RemoteManagementCommands
{
	MNG_KVM_INPUT_LOCK = 87,
	MNG_KVM_DISPLAY_INFO = 82,
	MNG_KVM_NOP = 0,
	MNG_KVM_KEY = 1,
	MNG_KVM_KEY_UNICODE = 85,
	MNG_KVM_KEY_CAPS = 86,
	MNG_KVM_MOUSE = 2,
	MNG_KVM_MOUSE_CURSOR = 88,
	MNG_KVM_MOUSE_MOVE = 89,
	MNG_KVM_PICTURE = 3,
	MNG_KVM_COPY = 4,
	MNG_KVM_COMPRESSION = 5,
	MNG_KVM_REFRESH = 6,
	MNG_KVM_SCREEN = 7,
	MNG_KVM_PAUSE = 8,
	MNG_TERMTEXT = 9,
	MNG_CTRLALTDEL = 10,
	MNG_KVM_GET_DISPLAYS = 11,
	MNG_KVM_SET_DISPLAY = 12,
	MNG_KVM_FRAME_RATE_TIMER = 13,
	MNG_KVM_INIT_TOUCH = 14,
	MNG_KVM_TOUCH = 15,
	MNG_KVM_CONNECTCOUNT = 16,
	MNG_KVM_MESSAGE = 17,
	MNG_KVM_KEYSTATE = 18,
	MNG_ECHO = 21,
	MNG_JUMBO = 27,
	MNG_GETDIR = 50,
	MNG_FILEMOVE = 51,
	MNG_FILEDELETE = 52,
	MNG_FILECOPY = 53,
	MNG_FILECREATEDIR = 54,
	MNG_FILETRANSFER = 55,
	MNG_FILEUPLOAD = 56,
	MNG_FILESEARCH = 57,
	MNG_FILETRANSFER2 = 58,
	MNG_KVM_DISCONNECT = 59,
	MNG_GETDIR2 = 60,						// Same as MNG_GETDIR but with date/time.
	MNG_FILEUPLOAD2 = 61,					// Used for slot based fast upload.
	MNG_FILEDELETEREC = 62,					// Same as MNG_FILEDELETE but recursive
	MNG_USERCONSENT = 63,					// Used to notify management console of user consent state
	MNG_DEBUG = 64,							// Debug/Logging Message for ILibRemoteLogging
	MNG_ERROR = 65,
	MNG_ENCAPSULATE_AGENT_COMMAND = 70
}RemoteManagementCommands;

// Bits of the 16-bit mask an agent sends with MNG_KVM_KEY_CAPS
#define KVM_KEY_CAPS_RIGHT_MODIFIERS	0x0001		// The right-hand modifier codes 161 and 165 are known
#define KVM_KEY_CAPS_HELD_MODIFIERS		0x0002		// The modifiers held for the viewer are set on every key posted, so the viewer can send Cmd shortcuts


#endif
