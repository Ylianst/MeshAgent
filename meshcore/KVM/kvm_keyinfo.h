/*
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

#ifndef __KVM_KEYINFO_H__
#define __KVM_KEYINFO_H__

#include <string.h>
#include "../meshdefines.h"

// The KVM sends the lock key state and its key abilities once at start and after that only when they change.
// A viewer that joins a running session gets neither, so the agent keeps the last of each and sends them again.
typedef struct kvm_keyinfo
{
	unsigned char keyState[5];	// The last MNG_KVM_KEYSTATE command, with its header
	unsigned char keyCaps[6];	// The last MNG_KVM_KEY_CAPS command, with its header
	int keyStateLen;
	int keyCapsLen;
} kvm_keyinfo;

typedef void(*kvm_keyinfo_write)(char *buffer, int bufferLen, void *user);

// Keeps a copy when the command is one of the two, called for every command the KVM sends
static inline void kvm_keyinfo_note(kvm_keyinfo *info, const char *buffer, int bufferLen)
{
	int type, size;
	if (buffer == NULL || bufferLen < 5) { return; }
	type = (((unsigned char)buffer[0]) << 8) | ((unsigned char)buffer[1]);
	size = (((unsigned char)buffer[2]) << 8) | ((unsigned char)buffer[3]);
	if (size != bufferLen) { return; }
	if (type == MNG_KVM_KEYSTATE && size == (int)sizeof(info->keyState)) { memcpy(info->keyState, buffer, (size_t)size); info->keyStateLen = size; }
	if (type == MNG_KVM_KEY_CAPS && size == (int)sizeof(info->keyCaps)) { memcpy(info->keyCaps, buffer, (size_t)size); info->keyCapsLen = size; }
}

// Sends the kept commands again, called when a viewer joins
static inline void kvm_keyinfo_replay(kvm_keyinfo *info, kvm_keyinfo_write write, void *user)
{
	if (info->keyStateLen > 0) { write((char*)info->keyState, info->keyStateLen, user); }
	if (info->keyCapsLen > 0) { write((char*)info->keyCaps, info->keyCapsLen, user); }
}

#endif
