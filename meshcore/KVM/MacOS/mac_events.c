#include "mac_events.h"
#include <assert.h>
#include <SystemConfiguration/SystemConfiguration.h>
#include <string.h>
#include <IOKit/hidsystem/IOLLEvent.h>
#include "../../../microstack/ILibParsers.h"
#include "../../meshdefines.h"

static int g_lMouseDown = 0;
static int g_rMouseDown = 0;
static int g_mMouseDown = 0;
static unsigned char g_keyHeld[128];	// Keys this process pressed for the viewer

static struct keymap_t g_keymap[] = {
	{ kVK_Space,		 VK_SPACE },
	{ kVK_CapsLock,		 VK_CAPITAL },
	{ kVK_ANSI_Q,        VK_Q },
	{ kVK_ANSI_W,        VK_W },
	{ kVK_ANSI_E,        VK_E },
	{ kVK_ANSI_R,        VK_R },
	{ kVK_ANSI_T,        VK_T },
	{ kVK_ANSI_Y,        VK_Y },
	{ kVK_ANSI_U,        VK_U },
	{ kVK_ANSI_I,        VK_I },
	{ kVK_ANSI_O,        VK_O },
	{ kVK_ANSI_P,        VK_P },
	{ kVK_ANSI_A,        VK_A },
	{ kVK_ANSI_S,        VK_S },
	{ kVK_ANSI_D,        VK_D },
	{ kVK_ANSI_F,        VK_F },
	{ kVK_ANSI_G,        VK_G },
	{ kVK_ANSI_H,        VK_H },
	{ kVK_ANSI_J,        VK_J },
	{ kVK_ANSI_K,        VK_K },
	{ kVK_ANSI_L,        VK_L },
	{ kVK_ANSI_Z,        VK_Z },
	{ kVK_ANSI_X,        VK_X },
	{ kVK_ANSI_C,        VK_C },
	{ kVK_ANSI_V,        VK_V },
	{ kVK_ANSI_B,        VK_B },
	{ kVK_ANSI_N,        VK_N },
	{ kVK_ANSI_M,        VK_M },
	{ kVK_ANSI_1,        VK_1 },
	{ kVK_ANSI_2,        VK_2 },
	{ kVK_ANSI_3,        VK_3 },
	{ kVK_ANSI_4,        VK_4 },
	{ kVK_ANSI_5,        VK_5 },
	{ kVK_ANSI_6,        VK_6 },
	{ kVK_ANSI_7,        VK_7 },
	{ kVK_ANSI_8,        VK_8 },
	{ kVK_ANSI_9,        VK_9 },
	{ kVK_ANSI_0,        VK_0 },
	{ kVK_Delete,        VK_BACK },
	{ kVK_Tab,           VK_TAB },
	{ kVK_ANSI_KeypadClear,            VK_CLEAR },
	{ kVK_Return,           VK_RETURN },
	// Print Screen, Scroll Lock and Pause of a PC keyboard are F13, F14 and F15 on a Mac
	{ kVK_F15,             VK_PAUSE },
	{ kVK_Escape,           VK_ESCAPE },
	{ kVK_ForwardDelete,           VK_DELETE },
	{ kVK_Home,             VK_HOME },
	{ kVK_LeftArrow,             VK_LEFT },
	{ kVK_UpArrow,               VK_UP },
	{ kVK_RightArrow,            VK_RIGHT },
	{ kVK_DownArrow,             VK_DOWN },
	{ kVK_PageUp,          VK_PRIOR },
	{ kVK_PageDown,        VK_NEXT },
	{ kVK_End,              VK_END },
	{ kVK_F13,             VK_SNAPSHOT },
	{ kVK_Help,           VK_INSERT },
	{ kVK_Help,             VK_HELP },
	{ kVK_Escape,            VK_CANCEL },
	{ kVK_F1,               VK_F1 },
	{ kVK_F2,               VK_F2 },
	{ kVK_F3,               VK_F3 },
	{ kVK_F4,               VK_F4 },
	{ kVK_F5,               VK_F5 },
	{ kVK_F6,               VK_F6 },
	{ kVK_F7,               VK_F7 },
	{ kVK_F8,               VK_F8 },
	{ kVK_F9,               VK_F9 },
	{ kVK_F10,              VK_F10 },
	{ kVK_F11,              VK_F11 },
	{ kVK_F12,              VK_F12 },
	{ kVK_F13,              VK_F13 },
	{ kVK_F14,              VK_F14 },
	{ kVK_F15,              VK_F15 },
	{ kVK_F16,              VK_F16 },
	{ kVK_F17,              VK_F17 },
	{ kVK_F18,              VK_F18 },
	{ kVK_F19,              VK_F19 },
	{ kVK_F20,              VK_F20 },
	{ kVK_ANSI_KeypadMultiply,      VK_MULTIPLY },
	{ kVK_ANSI_KeypadPlus,      VK_ADD },
	{ kVK_ANSI_Comma,     VK_SEPARATOR },
	{ kVK_ANSI_KeypadMinus,     VK_SUBTRACT },
	{ kVK_ANSI_KeypadDecimal,       VK_DECIMAL },
	{ kVK_ANSI_KeypadDivide,        VK_DIVIDE },
	{ kVK_ANSI_Keypad0,             VK_NUMPAD0 },
	{ kVK_ANSI_Keypad1,             VK_NUMPAD1 },
	{ kVK_ANSI_Keypad2,             VK_NUMPAD2 },
	{ kVK_ANSI_Keypad3,             VK_NUMPAD3 },
	{ kVK_ANSI_Keypad4,             VK_NUMPAD4 },
	{ kVK_ANSI_Keypad5,             VK_NUMPAD5 },
	{ kVK_ANSI_Keypad6,             VK_NUMPAD6 },
	{ kVK_ANSI_Keypad7,             VK_NUMPAD7 },
	{ kVK_ANSI_Keypad8,             VK_NUMPAD8 },
	{ kVK_ANSI_Keypad9,             VK_NUMPAD9 },
	{ kVK_Shift,          VK_SHIFT },
	{ kVK_Control,        VK_CONTROL },
	{ kVK_Option,            VK_MENU },
	{ kVK_Command,          VK_RWIN },
	{ kVK_Command,          VK_LWIN },
	{ kVK_JIS_Kana,       VK_KANA },
	{ kVK_ANSI_Semicolon,			   VK_OEM_1 },
	{ kVK_ANSI_Equal,		 	   VK_OEM_PLUS },
	{ kVK_ANSI_Comma,			   VK_OEM_COMMA },
	{ kVK_ANSI_Minus,		 	   VK_OEM_MINUS },
	{ kVK_ANSI_Period, 		   VK_OEM_PERIOD },
	{ kVK_ANSI_Slash, 	       VK_OEM_2  },
	{ kVK_ANSI_Grave, 		   VK_OEM_3 },
	{ kVK_ANSI_LeftBracket, 	   VK_OEM_4 },
	{ kVK_ANSI_Backslash,		   VK_OEM_5 },
	{ kVK_ANSI_RightBracket,	   VK_OEM_6 },
	{ kVK_ANSI_Quote,	   VK_OEM_7 },
	{ kVK_RightShift,     VK_RSHIFT },
	{ kVK_RightOption,    VK_RMENU }
};
static const int g_keymapLen = (int)(sizeof(g_keymap) / sizeof(g_keymap[0]));
extern int KVM_SEND(char *buffer, int bufferLen);

void kvm_server_sendmsg(char *msg)
{
	int msgLen = strnlen_s(msg, 255);
	char buffer[512];

	((unsigned short*)buffer)[0] = (unsigned short)htons((unsigned short)MNG_ERROR);	// Write the type
	((unsigned short*)buffer)[1] = (unsigned short)htons((unsigned short)(msgLen + 4));	// Write the size
	memcpy_s(buffer + 4, 512 - 4, msg, msgLen);

	KVM_SEND(buffer, msgLen + 4);
}

char* getCurrentSession() {
	SCDynamicStoreRef store;
    CFStringRef name;
    uid_t uid;
    char *buf;
    Boolean ok;
	
	buf = (char *)malloc (BUFSIZ);
    store = SCDynamicStoreCreate(NULL, CFSTR("GetConsoleUser"), NULL, NULL);
    assert(store != NULL);
    name = SCDynamicStoreCopyConsoleUser(store, &uid, NULL);
    CFRelease(store);
	
    if (name != NULL) {
        ok = CFStringGetCString(name, buf, BUFSIZ, kCFStringEncodingUTF8);
        assert(ok == true);
        CFRelease(name);
    } else {
        strcpy(buf, "<none>");
    }

	return buf;
}

extern int set_kbd_state(int state);
extern int get_kbd_state();
extern void kvm_queue_message(unsigned short type, const void *payload, unsigned short payloadLen);
#define KVM_KEY_OWN_FLAGS (kCGEventFlagMaskSecondaryFn | kCGEventFlagMaskNumericPad | kCGEventFlagMaskHelp)
#define KVM_MODIFIER_FLAGS (kCGEventFlagMaskShift | kCGEventFlagMaskControl | kCGEventFlagMaskAlternate | kCGEventFlagMaskCommand | \
	NX_DEVICELSHIFTKEYMASK | NX_DEVICERSHIFTKEYMASK | NX_DEVICELCTLKEYMASK | NX_DEVICERCTLKEYMASK | \
	NX_DEVICELALTKEYMASK | NX_DEVICERALTKEYMASK | NX_DEVICELCMDKEYMASK | NX_DEVICERCMDKEYMASK)

static int kvm_is_modifier(CGKeyCode k)
{
	return(k == kVK_Shift || k == kVK_RightShift || k == kVK_Control || k == kVK_RightControl || k == kVK_Option || k == kVK_RightOption ||
		k == kVK_Command || k == kVK_RightCommand || k == kVK_CapsLock || k == kVK_Function);
}

// The Fn, keypad and Help bits a hardware key sets on its own key-down
static CGEventFlags kvm_key_own_flags(CGKeyCode k)
{
	switch (k)
	{
		case kVK_LeftArrow: case kVK_RightArrow: case kVK_UpArrow: case kVK_DownArrow:
			return(kCGEventFlagMaskSecondaryFn | kCGEventFlagMaskNumericPad);
		case kVK_Help:
			return(kCGEventFlagMaskSecondaryFn | kCGEventFlagMaskHelp);
		case kVK_Home: case kVK_End: case kVK_PageUp: case kVK_PageDown: case kVK_ForwardDelete:
			return(kCGEventFlagMaskSecondaryFn);
		case kVK_ANSI_Keypad0: case kVK_ANSI_Keypad1: case kVK_ANSI_Keypad2: case kVK_ANSI_Keypad3: case kVK_ANSI_Keypad4:
		case kVK_ANSI_Keypad5: case kVK_ANSI_Keypad6: case kVK_ANSI_Keypad7: case kVK_ANSI_Keypad8: case kVK_ANSI_Keypad9:
		case kVK_ANSI_KeypadDecimal: case kVK_ANSI_KeypadMultiply: case kVK_ANSI_KeypadPlus: case kVK_ANSI_KeypadClear:
		case kVK_ANSI_KeypadDivide: case kVK_ANSI_KeypadEnter: case kVK_ANSI_KeypadMinus: case kVK_ANSI_KeypadEquals:
			return(kCGEventFlagMaskNumericPad);
		default:
			return(0);
	}
}

// The modifier bits of the keys this process holds for the viewer
static CGEventFlags kvm_held_flags(void)
{
	CGEventFlags f = 0;
	if (g_keyHeld[kVK_Shift]) { f |= kCGEventFlagMaskShift | NX_DEVICELSHIFTKEYMASK; }
	if (g_keyHeld[kVK_RightShift]) { f |= kCGEventFlagMaskShift | NX_DEVICERSHIFTKEYMASK; }
	if (g_keyHeld[kVK_Control]) { f |= kCGEventFlagMaskControl | NX_DEVICELCTLKEYMASK; }
	if (g_keyHeld[kVK_RightControl]) { f |= kCGEventFlagMaskControl | NX_DEVICERCTLKEYMASK; }
	if (g_keyHeld[kVK_Option]) { f |= kCGEventFlagMaskAlternate | NX_DEVICELALTKEYMASK; }
	if (g_keyHeld[kVK_RightOption]) { f |= kCGEventFlagMaskAlternate | NX_DEVICERALTKEYMASK; }
	if (g_keyHeld[kVK_Command]) { f |= kCGEventFlagMaskCommand | NX_DEVICELCMDKEYMASK; }
	if (g_keyHeld[kVK_RightCommand]) { f |= kCGEventFlagMaskCommand | NX_DEVICERCMDKEYMASK; }
	return(f);
}

// The viewer sends a modifier press right before the key, click or wheel turn that needs it, before the system-wide flags may have it.
// So every event posted gets its modifier bits from the keys this process holds. extra adds the bits of the key itself.
static void kvm_set_held_flags(CGEventRef e, CGEventFlags extra)
{
	if (e != NULL) { CGEventSetFlags(e, (CGEventGetFlags(e) & ~(CGEventFlags)(KVM_MODIFIER_FLAGS | KVM_KEY_OWN_FLAGS)) | kvm_held_flags() | extra); }
}

void MouseAction(double absX, double absY, int button, short wheel)
{
	CGPoint curPos;
	CGEventRef e;
	CGEventType event;
	CGEventSourceRef source;

	curPos.x = absX;
	curPos.y = absY;

	source = CGEventSourceCreate(kCGEventSourceStateHIDSystemState);
	
	
	if (g_lMouseDown || g_rMouseDown || g_mMouseDown) {
		event = g_lMouseDown ? kCGEventLeftMouseDragged : (g_rMouseDown ? kCGEventRightMouseDragged : kCGEventOtherMouseDragged);
		e = CGEventCreateMouseEvent(source, event, curPos, (event == kCGEventOtherMouseDragged) ? kCGMouseButtonCenter : 1);
		kvm_set_held_flags(e, 0);
		CGEventPost(kCGHIDEventTap, e);
		CGEventPost(kCGSessionEventTap, e);
		CFRelease(e);
	}
	else {
		// Post a synthetic mouse-moved event instead of CGWarpMouseCursorPosition.
		// On macOS Tahoe, CGWarpMouseCursorPosition appears to register as a
		// genuine cursor presence at the destination — when the browser-side
		// initial cursor sits over the upper-right corner of the video pane on
		// connect, the warped OS cursor lingers in the screen's top-right hot-
		// corner zone long enough for the system to fire Notification Center
		// (Calendar / Weather widgets) and Mission Control. Posting a
		// mouseMoved CGEvent goes through the normal HID-event path, which
		// behaves like real mouse movement: the cursor passes through
		// coordinates rather than being teleported to + held at them, and
		// hot-corner watchers don't trigger on transient passage.
		e = CGEventCreateMouseEvent(source, kCGEventMouseMoved, curPos, 0);
		kvm_set_held_flags(e, 0);
		CGEventPost(kCGHIDEventTap, e);
		CGEventPost(kCGSessionEventTap, e);
		CFRelease(e);
	}
	
	if (button != 0) {
		CGMouseButton cgButton = 1;
		int known = 1;

		switch (button) {
			case MOUSEEVENTF_LEFTDOWN:
				event = kCGEventLeftMouseDown;
				g_lMouseDown = 1;
				break;
			case MOUSEEVENTF_RIGHTDOWN:
				g_rMouseDown = 1;
				event = kCGEventRightMouseDown;
				break;
			case MOUSEEVENTF_LEFTUP:
				g_lMouseDown = 0;
				event = kCGEventLeftMouseUp;
				break;
			case MOUSEEVENTF_RIGHTUP:
				g_rMouseDown = 0;
				event = kCGEventRightMouseUp;
				break;
			case MOUSEEVENTF_MIDDLEDOWN:
				g_mMouseDown = 1;
				event = kCGEventOtherMouseDown;
				cgButton = kCGMouseButtonCenter;
				break;
			case MOUSEEVENTF_MIDDLEUP:
				g_mMouseDown = 0;
				event = kCGEventOtherMouseUp;
				cgButton = kCGMouseButtonCenter;
				break;
			default:
				known = 0;
				break;
		}

		if (button == 0x88) 
		{
			// Double click, this is useful on MacOS.
			e = CGEventCreateMouseEvent(source, kCGEventLeftMouseDown, curPos, 1);
			kvm_set_held_flags(e, 0);
			CGEventSetIntegerValueField(e, kCGMouseEventClickState, 2);
			CGEventPost(kCGHIDEventTap, e);
			CGEventSetType(e, kCGEventLeftMouseUp);
			CGEventPost(kCGHIDEventTap, e);
		}
		else if (known)
		{
			e = CGEventCreateMouseEvent(source, event, curPos, cgButton);
			kvm_set_held_flags(e, 0);
			CGEventPost(kCGHIDEventTap, e);
		}
		else
		{
			// A button code without a case above has no event type, so nothing is posted for it
			e = NULL;
		}
		if (e != NULL) { CFRelease(e); }
	}
	else if (wheel != 0)
	{
		e = CGEventCreateScrollWheelEvent(source, kCGScrollEventUnitPixel, 1, wheel);
		kvm_set_held_flags(e, 0);
		CGEventPost(kCGHIDEventTap, e);
		CFRelease(e);
	}
	if (source != NULL) CFRelease(source);
}

// The system-wide flags follow the last posted event, so an event made from that state writes back whatever was set there.
// A modifier left held by the agent of an ended session, or a key's own Fn or keypad bit, then stayed set for every later key.
// So the modifier bits come from the keys this process holds, and a key's own bits are set on its key-down only.
static void kvm_post_key(CGEventSourceRef source, CGKeyCode keycode, int down)
{
	CGEventRef e = CGEventCreateKeyboardEvent(source, keycode, down ? true : false);
	if (e == NULL) { return; }
	if (keycode < sizeof(g_keyHeld)) { g_keyHeld[keycode] = down ? 1 : 0; }
	kvm_set_held_flags(e, down ? kvm_key_own_flags(keycode) : 0);
	CGEventPost(kCGHIDEventTap, e);
	CFRelease(e);
}

// Other keys go up before the modifiers, so a key-up that still carries a modifier does not write it back after the modifier's own key-up
static void kvm_release_keys(CGEventSourceRef source, int modifiersToo)
{
	int pass, k;
	for (pass = 0; pass < (modifiersToo ? 2 : 1); ++pass)
	{
		for (k = 0; k < (int)sizeof(g_keyHeld); ++k)
		{
			if (g_keyHeld[k] && kvm_is_modifier((CGKeyCode)k) == pass) { kvm_post_key(source, (CGKeyCode)k, 0); }
		}
	}
}

// A mouse button the viewer still holds goes up at the place the pointer is now
static void kvm_release_buttons(CGEventSourceRef source)
{
	int *held[] = { &g_lMouseDown, &g_rMouseDown, &g_mMouseDown };
	CGEventType types[] = { kCGEventLeftMouseUp, kCGEventRightMouseUp, kCGEventOtherMouseUp };
	CGEventRef e = CGEventCreate(NULL);
	CGPoint pos;
	int i;

	if (e == NULL) { return; }
	pos = CGEventGetLocation(e);
	CFRelease(e);
	for (i = 0; i < 3; ++i)
	{
		if (*held[i] == 0) { continue; }
		*held[i] = 0;
		// The index is also the button number: left 0, right 1, center 2
		if ((e = CGEventCreateMouseEvent(source, types[i], pos, (CGMouseButton)i)) == NULL) { continue; }
		kvm_set_held_flags(e, 0);
		CGEventPost(kCGHIDEventTap, e);
		CFRelease(e);
	}
}

// The viewer is gone, so nothing it pressed stays down
void kvm_keys_release_all(void)
{
	CGEventSourceRef source = CGEventSourceCreate(kCGEventSourceStateHIDSystemState);
	kvm_release_buttons(source);
	kvm_release_keys(source, 1);
	if (source != NULL) { CFRelease(source); }
}

// A modifier pressed by the agent of an ended session is still down, which also changes mouse clicks and local typing.
// So each one gets a key-up, and a flags change then sets the system-wide flags to what this process holds.
void kvm_keys_release_stale(void)
{
	static const CGKeyCode mods[] = { kVK_Shift, kVK_RightShift, kVK_Control, kVK_RightControl, kVK_Option, kVK_RightOption, kVK_Command, kVK_RightCommand };
	CGEventFlags flags = CGEventSourceFlagsState(kCGEventSourceStateHIDSystemState);
	CGEventSourceRef source;
	CGEventRef e;
	int i;

	if (((flags & KVM_MODIFIER_FLAGS) & ~kvm_held_flags()) == 0) { return; }
	source = CGEventSourceCreate(kCGEventSourceStateHIDSystemState);
	for (i = 0; i < (int)(sizeof(mods) / sizeof(mods[0])); ++i)
	{
		if (!g_keyHeld[mods[i]] && CGEventSourceKeyState(kCGEventSourceStateHIDSystemState, mods[i])) { kvm_post_key(source, mods[i], 0); }
	}
	if ((e = CGEventCreate(source)) != NULL)
	{
		CGEventSetType(e, kCGEventFlagsChanged);
		CGEventSetFlags(e, (flags & ~(CGEventFlags)(KVM_MODIFIER_FLAGS | KVM_KEY_OWN_FLAGS)) | kvm_held_flags());
		CGEventPost(kCGHIDEventTap, e);
		CFRelease(e);
	}
	if (source != NULL) { CFRelease(source); }
}

// Tells the viewer the lock key state now in force
static void kvm_send_keystate(void)
{
	unsigned char state = (unsigned char)get_kbd_state();
	kvm_queue_message(MNG_KVM_KEYSTATE, &state, 1);
}

void KeyAction(unsigned char vk, int up)
{
	int i;
	CGKeyCode keycode = 0;
	CGEventSourceRef source;

	//ILIBLOGMESSAGEX("NORMAL: %u [%d]", vk, up);
	if (up == 4) { up = 0; }

	if (vk == VK_CAPITAL || vk == 0x90 || vk == 0x91)
	{
		// CAPS LOCK, NUM LOCK and SCROLL LOCK toggle on the key-up
		if (up) { set_kbd_state(get_kbd_state() ^ (vk == VK_CAPITAL ? 4 : (vk == 0x90 ? 1 : 2))); kvm_send_keystate(); }
		return;
	}

	for (i = 0; i < g_keymapLen; i++)
	{
		if (g_keymap[i].vk == vk) { keycode = g_keymap[i].keycode; break; }
	}
	if (i == g_keymapLen) { return; }

	// A key-up for a key this process did not press changes nothing, so it is skipped.
	// Modifier key-ups stay, because the viewer releases its modifiers this way after a reconnect.
	if (up && keycode < sizeof(g_keyHeld) && !g_keyHeld[keycode] && !kvm_is_modifier(keycode)) { return; }

	source = CGEventSourceCreate(kCGEventSourceStateHIDSystemState);
	// A Mac browser sends no key-up for a key released while Cmd is held, so those keys go up before Cmd does
	if (up && keycode == kVK_Command) { kvm_release_keys(source, 0); }
	kvm_post_key(source, keycode, !up);
	if (source != NULL) { CFRelease(source); }
}
void KeyActionUnicode(uint16_t unicode, int up)
{
	if (up == 0)
	{
		// The character is typed on the key-down, and the key-up follows at once so keycode 0 is not left held
		CGEventRef key;
		int down;
		for (down = 1; down >= 0; --down)
		{
			if ((key = CGEventCreateKeyboardEvent(NULL, 0, down ? true : false)) == NULL) { return; }
			CGEventKeyboardSetUnicodeString(key, 1, (UniChar*)&unicode);
			kvm_set_held_flags(key, 0);
			CGEventPost(kCGHIDEventTap, key);
			CFRelease(key);
		}
	}
}
