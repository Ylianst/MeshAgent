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

// The Screen Recording and Accessibility permissions of the macOS KVM: what is granted, the dialogs that ask for them, and the restart a new Screen Recording grant needs

#include "mac_permissions.h"
#include "mac_permissions_text.h"
#include <Carbon/Carbon.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <string.h>
#include <grp.h>
#include <fcntl.h>
#include <membership.h>
#include <libproc.h>
#include <time.h>
#include <errno.h>
#include <limits.h>
#include <spawn.h>
#include <mach-o/dyld.h>
#include <notify.h>
#include <dlfcn.h>

extern char **environ;

// The launchd job label of this process, or NULL when launchd did not start it. A process started from Terminal has "0".
static const char* macperm_job_label(void)
{
	const char *jobLabel = getenv("XPC_SERVICE_NAME");
	return((jobLabel != NULL && jobLabel[0] != 0 && strcmp(jobLabel, "0") != 0) ? jobLabel : NULL);
}

// The service name from the launchd label, which is "<service>" for the daemon and "<service>-launchagent" for the LaunchAgent.
// Returns its length, and 0 without a label.
static size_t macperm_service_name(const char **name)
{
	static const char suffix[] = "-launchagent";
	size_t len;

	*name = macperm_job_label();
	len = *name != NULL ? strlen(*name) : 0;
	if (len > sizeof(suffix) - 1 && strcmp(*name + len - (sizeof(suffix) - 1), suffix) == 0) { len -= sizeof(suffix) - 1; }
	return(len);
}

// The pid of a launcher that started this process and holds its privacy grants, 0 without one
static int macperm_launcher_pid(void)
{
	return(0);
}

#define MACPERM_SCREEN 1
#define MACPERM_INPUT 2

// The SDK marks CGPreflightScreenCaptureAccess() and CGRequestScreenCaptureAccess() as macOS 10.15, but the CoreGraphics of 10.15.8 does not have them.
// A direct call there ends the process at the first call (dyld "Symbol not found"), so they are looked up at run time, and a macOS without them gets the checks below.
typedef bool (*macperm_access_fn)(void);

// Without Screen Recording, 10.15 hides the names of other processes' windows, so one visible name at the normal or Dock level means access
static int macperm_names_visible(void)
{
	CFArrayRef list = CGWindowListCopyWindowInfo(kCGWindowListOptionAll, kCGNullWindowID);
	int normalLevel = CGWindowLevelForKey(kCGNormalWindowLevelKey), dockLevel = CGWindowLevelForKey(kCGDockWindowLevelKey);
	int ret = 0;
	CFIndex i;

	if (list == NULL) { return(0); }
	for (i = 0; i < CFArrayGetCount(list) && !ret; ++i)
	{
		CFDictionaryRef w = (CFDictionaryRef)CFArrayGetValueAtIndex(list, i);
		CFNumberRef pid = (CFNumberRef)CFDictionaryGetValue(w, kCGWindowOwnerPID);
		CFNumberRef layer = (CFNumberRef)CFDictionaryGetValue(w, kCGWindowLayer);
		int ownerPid = 0, level = 0;

		if (pid == NULL || !CFNumberGetValue(pid, kCFNumberIntType, &ownerPid) || ownerPid == (int)getpid()) { continue; }
		if (CFDictionaryGetValue(w, kCGWindowName) == NULL) { continue; }
		if (layer == NULL || !CFNumberGetValue(layer, kCFNumberIntType, &level)) { continue; }
		ret = (level == normalLevel || level == dockLevel);
	}
	CFRelease(list);
	return(ret);
}

static int macperm_screen_granted(void)
{
	macperm_access_fn preflight = (macperm_access_fn)dlsym(RTLD_DEFAULT, "CGPreflightScreenCaptureAccess");
	return(preflight != NULL ? preflight() : macperm_names_visible());
}

// Without CGRequestScreenCaptureAccess(), the first capture of the screen shows macOS's request
static void macperm_screen_request(void)
{
	macperm_access_fn request = (macperm_access_fn)dlsym(RTLD_DEFAULT, "CGRequestScreenCaptureAccess");
	CGImageRef image;

	if (request != NULL) { request(); return; }
	if ((image = CGDisplayCreateImageForRect(CGMainDisplayID(), CGRectMake(0, 0, 1, 1))) != NULL) { CGImageRelease(image); }
}

int macperm_granted(void)
{
	int ret = AXIsProcessTrusted() ? MACPERM_INPUT : 0;
	if (macperm_screen_granted()) { ret |= MACPERM_SCREEN; }
	return(ret);
}

// Asks a new child what is granted now, -1 when that fails
static int macperm_ask_child(void)
{
	char path[PATH_MAX];
	uint32_t len = sizeof(path);
	char *args[] = { path, "-kvmpermcheck", NULL };
	pid_t pid;
	int status;

	if (_NSGetExecutablePath(path, &len) != 0) { return(-1); }
	if (posix_spawn(&pid, path, NULL, NULL, args, environ) != 0) { return(-1); }
	while (waitpid(pid, &status, 0) < 0) { if (errno != EINTR) { return(-1); } }
	return(WIFEXITED(status) ? WEXITSTATUS(status) : -1);
}

// A running process does not see a new grant: Screen Recording is only read once per process, and since macOS 27.3 the mouse and keyboard access too.
// So a new child is asked.
static int macperm_is_on(int bit)
{
	int now = macperm_ask_child();
	return(now >= 0 && (now & bit));
}

// The prompt flags are one name per line in "<executable>.kvmprefs", shared by every user of this install, because the Screen Recording and Accessibility grants are machine-wide too.
// The uninstall deletes it with the other "<executable>.*" files, so a new install asks again.
static int macperm_prefs_path(char *buf, size_t bufLen)
{
	uint32_t len = (uint32_t)bufLen;
	if (_NSGetExecutablePath(buf, &len) != 0) { return(0); }
	return(strlcat(buf, ".kvmprefs", bufLen) < bufLen);
}

// The user's processes cannot create files in the install folder, so the root daemon creates the file at start, writable by the staff group
void macperm_prefs_prepare(void)
{
	char path[PATH_MAX];
	struct group *staff;
	int fd;

	if (getuid() != 0 || macperm_job_label() == NULL || !macperm_prefs_path(path, sizeof(path))) { return; }
	if ((fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0664)) < 0) { return; }
	if ((staff = getgrnam("staff")) != NULL) { fchown(fd, 0, staff->gr_gid); }
	fchmod(fd, 0664);
	close(fd);
}

// Reads a flag and adds it when "set" is not 0. Returns the value it had.
// Any login user can write the file, so it is only searched for whole lines and nothing else is taken from it.
static int macperm_prefs_flag(const char *name, int set)
{
	char path[PATH_MAX], data[512];
	char line[64];
	struct stat st;
	ssize_t got = 0;
	int fd, lineLen, was = 0;

	lineLen = snprintf(line, sizeof(line), "\n%s\n", name);
	if (lineLen <= 0 || lineLen >= (int)sizeof(line) || !macperm_prefs_path(path, sizeof(path))) { return(0); }
	if ((fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)) >= 0)
	{
		if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode))
		{
			data[0] = '\n';
			got = read(fd, data + 1, sizeof(data) - 3);
			if (got < 0) { got = 0; }
			if (got > 0 && data[got] != '\n') { data[++got] = '\n'; }
			data[got + 1] = 0;
			was = strstr(data, line) != NULL;
		}
		close(fd);
	}
	if (set && !was && (fd = open(path, O_WRONLY | O_APPEND | O_NOFOLLOW | O_CLOEXEC)) >= 0)
	{
		if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) { write(fd, line + 1, lineLen - 1); }
		close(fd);
	}
	return(was);
}

// System Settings lists the process that holds the grants, which is meshagent-launcher when that started this process.
// Otherwise it lists the file name, and the -kvm0 child is started with argv[0] "meshagent_osx64" instead.
static const char* macperm_program_name(void)
{
	static char name[PATH_MAX];
	char path[PROC_PIDPATHINFO_MAXSIZE];
	uint32_t len = sizeof(path);
	const char *slash;

	if (name[0] == 0)
	{
		if (macperm_launcher_pid() == 0 || proc_pidpath(macperm_launcher_pid(), path, sizeof(path)) <= 0)
		{
			if (_NSGetExecutablePath(path, &len) != 0) { path[0] = 0; }
		}
		slash = strrchr(path, '/');
		strlcpy(name, slash != NULL ? slash + 1 : getprogname(), sizeof(name));
	}
	return(name);
}

static CFStringRef macperm_program_text(void)
{
	static CFStringRef program = NULL;
	if (program == NULL) { program = CFStringCreateWithCString(NULL, macperm_program_name(), kCFStringEncodingUTF8); }
	return(program != NULL ? program : CFSTR("meshagent"));
}

// The texts in the best language for this user, English when there is none
static const macperm_text_set* macperm_texts(void)
{
	static const macperm_text_set *chosen = NULL;
	CFIndex i, count = sizeof(g_macpermTexts) / sizeof(g_macpermTexts[0]);
	CFMutableArrayRef languages;
	CFArrayRef preferred;

	if (chosen != NULL) { return(chosen); }
	chosen = &g_macpermTexts[0];
	if ((languages = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks)) == NULL) { return(chosen); }
	for (i = 0; i < count; ++i) { CFArrayAppendValue(languages, g_macpermTexts[i].language); }
	preferred = CFBundleCopyLocalizationsForPreferences(languages, NULL);
	if (preferred != NULL && CFArrayGetCount(preferred) > 0)
	{
		for (i = 0; i < count; ++i) { if (CFEqual(g_macpermTexts[i].language, CFArrayGetValueAtIndex(preferred, 0))) { chosen = &g_macpermTexts[i]; } }
	}
	if (preferred != NULL) { CFRelease(preferred); }
	CFRelease(languages);
	return(chosen);
}

static void macperm_show_pane(const char *url)
{
	CFURLRef ref = CFURLCreateWithBytes(NULL, (const UInt8*)url, strlen(url), kCFStringEncodingASCII, NULL);
	if (ref != NULL) { LSOpenCFURLRef(ref, NULL); CFRelease(ref); }
}

// Restart through launchd, because a new Screen Recording grant only works in a new process.
// kickstart -k kills the job's main process, so reaching _exit(3) means it failed and KeepAlive has to restart it.
// Behind meshagent-launcher the main process is the launcher, so there the exit status alone restarts the job.
static void macperm_restart_agent(void)
{
	char target[160];
	char *args[] = { "/bin/launchctl", "kickstart", "-k", target, NULL };
	const char *jobLabel = macperm_job_label();
	pid_t pid;
	int status;

	if (jobLabel != NULL && macperm_launcher_pid() == 0)
	{
		snprintf(target, sizeof(target), "gui/%u/%s", (unsigned int)getuid(), jobLabel);
		if (posix_spawn(&pid, args[0], NULL, NULL, args, environ) == 0)
		{
			while (waitpid(pid, &status, 0) < 0 && errno == EINTR) { }
		}
	}
	_exit(3);
}

static int g_macpermOnGrant = 0;
static volatile int g_macpermWatching = 0;
static volatile int g_macpermScreenDone = 0;

// The Screen Recording grant is machine-wide but only works in a process started after it, so the process that sees it tells the -kvmagent of every other user.
// The name is per service, for the LaunchAgent and the -kvm0 child alike.
static int macperm_notice_name(char *buf, size_t bufLen)
{
	const char *jobLabel = NULL;
	size_t len = macperm_service_name(&jobLabel);
	int written;

	written = len > 0 ? snprintf(buf, bufLen, "meshagent.kvm.%.*s.screen", (int)len, jobLabel) : snprintf(buf, bufLen, "meshagent.kvm.screen");
	return(written > 0 && (size_t)written < bufLen);
}

// The prompt, the silent check and the notification can all see the grant, and only the first may restart, or a second kickstart hits the new process
static void macperm_screen_done(int onGrant)
{
	char name[200];

	if (!__sync_bool_compare_and_swap(&g_macpermScreenDone, 0, 1)) { return; }
	if (macperm_notice_name(name, sizeof(name))) { notify_post(name); }
	if (onGrant == MACPERM_PROMPT_RESTART) { macperm_restart_agent(); }
	_exit(3);
}

static void* macperm_notice_thread(void *arg)
{
	int fd = (int)(intptr_t)arg, token;
	time_t last = 0;

	while (read(fd, &token, sizeof(token)) == sizeof(token))
	{
		// Any process can post the name, so a post only starts a check, at most one every 5 s
		if (time(NULL) - last < 5) { continue; }
		last = time(NULL);
		if (macperm_is_on(MACPERM_SCREEN)) { macperm_screen_done(g_macpermOnGrant); }
	}
	return(NULL);
}

// Also runs after "Not now" and "Don't ask again", because that user's process needs the restart just as well
static void macperm_notice_start(void)
{
	char name[200];
	int fd, token;
	pthread_t t;

	if (g_macpermOnGrant == 0 || (macperm_granted() & MACPERM_SCREEN) || !macperm_notice_name(name, sizeof(name))) { return; }
	if (notify_register_file_descriptor(name, &fd, 0, &token) != NOTIFY_STATUS_OK) { return; }
	fcntl(fd, F_SETFD, FD_CLOEXEC);
	if (pthread_create(&t, NULL, macperm_notice_thread, (void*)(intptr_t)fd) == 0) { pthread_detach(t); }
	else { notify_cancel(token); }
}

// Checks every 5 s, at most "rounds" times, whether the grant is on
static int macperm_poll(int bit, int rounds)
{
	int i;
	for (i = 0; i < rounds; ++i)
	{
		if (macperm_is_on(bit)) { return(1); }
		sleep(5);
	}
	return(0);
}

// Shows the window and checks the grant every 5 s, at most "rounds" times. Returns 1 when granted and -1 when the window cannot be shown.
// "answered" is set when a button was chosen, and "response" then holds the button.
static int macperm_run_note(CFDictionaryRef dict, int bit, int rounds, int *answered, CFOptionFlags *response)
{
	CFUserNotificationRef note = dict != NULL ? CFUserNotificationCreate(NULL, 0, kCFUserNotificationNoteAlertLevel, NULL, dict) : NULL;
	int i, granted = 0;

	*answered = 0;
	if (note == NULL) { return(-1); }
	for (i = 0; i < rounds && !granted && !*answered; ++i)
	{
		if (macperm_is_on(bit)) { granted = 1; }
		else { *answered = (CFUserNotificationReceiveResponse(note, 5, response) == 0); }
	}
	if (!*answered) { CFUserNotificationCancel(note); }
	CFRelease(note);
	return(granted);
}

// macOS shows its own Screen Recording and Accessibility requests in windows of this process
#define MACPERM_REQUEST_OWNER CFSTR("universalAccessAuthWarn")
#define MACPERM_WINDOW_REQUEST 1
#define MACPERM_WINDOW_SETTINGS 2
#define MACPERM_WINDOW_MAX 16

static int macperm_path_ends_with(const char *path, const char *tail)
{
	size_t len = strlen(path), tailLen = strlen(tail);
	return(len >= tailLen && strcmp(path + len - tailLen, tail) == 0);
}

// The app is called System Preferences before macOS 13
static int macperm_is_settings_app(const char *path)
{
	return(macperm_path_ends_with(path, "/System Settings.app/Contents/MacOS/System Settings") || macperm_path_ends_with(path, "/System Preferences.app/Contents/MacOS/System Preferences"));
}

// Returns 1 when System Settings of this user started at or after "since", which is how macOS's request opens it
static int macperm_settings_started(time_t since)
{
	char path[PROC_PIDPATHINFO_MAXSIZE];
	struct proc_bsdinfo info;
	pid_t *pids;
	int i, count, found = 0;

	if ((count = proc_listallpids(NULL, 0)) <= 0 || (pids = (pid_t*)calloc((size_t)count + 16, sizeof(pid_t))) == NULL) { return(0); }
	count = proc_listallpids(pids, (int)((count + 16) * sizeof(pid_t)));
	for (i = 0; i < count && !found; ++i)
	{
		if (proc_pidpath(pids[i], path, sizeof(path)) <= 0 || !macperm_is_settings_app(path)) { continue; }
		found = proc_pidinfo(pids[i], PROC_PIDTBSDINFO, 0, &info, sizeof(info)) == (int)sizeof(info) && info.pbi_uid == getuid() && (time_t)info.pbi_start_tvsec >= since;
	}
	free(pids);
	return(found);
}

static int macperm_window_matches(CFDictionaryRef w, int kind)
{
	char path[PROC_PIDPATHINFO_MAXSIZE];
	CFStringRef owner;
	CFNumberRef pid;
	int p = 0;

	if (kind == MACPERM_WINDOW_REQUEST)
	{
		owner = (CFStringRef)CFDictionaryGetValue(w, kCGWindowOwnerName);
		return(owner != NULL && CFStringCompare(owner, MACPERM_REQUEST_OWNER, 0) == kCFCompareEqualTo);
	}

	// The owner name of Settings is translated, the path of its executable is not
	pid = (CFNumberRef)CFDictionaryGetValue(w, kCGWindowOwnerPID);
	if (pid == NULL || !CFNumberGetValue(pid, kCFNumberIntType, &p) || proc_pidpath(p, path, sizeof(path)) <= 0) { return(0); }
	return(macperm_is_settings_app(path));
}

// Writes the numbers of the windows of that kind on screen now and returns how many there are
static int macperm_list_windows(int kind, CGWindowID *ids, int max)
{
	CFArrayRef list = CGWindowListCopyWindowInfo(kCGWindowListOptionOnScreenOnly | kCGWindowListExcludeDesktopElements, kCGNullWindowID);
	CFIndex i;
	int count = 0;

	if (list == NULL) { return(0); }
	for (i = 0; i < CFArrayGetCount(list) && count < max; ++i)
	{
		CFDictionaryRef w = (CFDictionaryRef)CFArrayGetValueAtIndex(list, i);
		CFNumberRef number = (CFNumberRef)CFDictionaryGetValue(w, kCGWindowNumber);
		if (number != NULL && macperm_window_matches(w, kind) && CFNumberGetValue(number, kCFNumberSInt32Type, &ids[count])) { ++count; }
	}
	CFRelease(list);
	return(count);
}

// Returns 1 when a window of that kind is on screen that is not in "before"
static int macperm_new_window_shown(int kind, const CGWindowID *before, int beforeCount)
{
	CGWindowID now[MACPERM_WINDOW_MAX];
	int i, j, count = macperm_list_windows(kind, now, MACPERM_WINDOW_MAX);

	for (i = 0; i < count; ++i)
	{
		for (j = 0; j < beforeCount && before[j] != now[i]; ++j) { }
		if (j == beforeCount) { return(1); }
	}
	return(0);
}

// Looks for a window of that kind for appearChecks times 250 ms, then waits while it is open, at most 5 minutes. Returns 1 as soon as the grant is on.
// Only a request window that was not there before counts, because a Screen Recording request stays open after the grant until the asking process exits.
// "appeared" may be NULL, otherwise it is set to 1 when such a window was seen.
static int macperm_follow_window(int kind, int bit, const CGWindowID *before, int beforeCount, int appearChecks, int *appeared)
{
	int i, windowShown = 0;

	for (i = 0; i < appearChecks && !windowShown; ++i) { usleep(250000); windowShown = macperm_new_window_shown(kind, before, beforeCount); }
	if (appeared != NULL) { *appeared = windowShown; }
	for (i = 0; windowShown && i < 600; ++i)
	{
		if (i % 10 == 0 && macperm_is_on(bit)) { return(1); }
		usleep(500000);
		windowShown = macperm_new_window_shown(kind, before, beforeCount);
	}
	return(macperm_is_on(bit));
}

static int macperm_switch_dialog(int bit, CFStringRef name, const char *paneUrl, int admin);
static int macperm_add_dialog(int bit, const char *paneUrl, int admin);

// macOS version as major * 100 + minor, so 27.3 is 2703, and 0 when it cannot be read
static int macperm_os_version(void)
{
	static int version = -1;
	char v[32];
	size_t len = sizeof(v);
	int osMajor = 0, osMinor = 0;

	if (version < 0)
	{
		if (sysctlbyname("kern.osproductversion", v, &len, NULL, 0) == 0) { sscanf(v, "%d.%d", &osMajor, &osMinor); }
		version = osMajor * 100 + osMinor;
	}
	return(version);
}

// Since macOS 27.3 an app without Apple's assistive technology entitlement is not listed by itself, so the user has to add it with +.
// The menu of + offers it under "Recently Requested", because it checked for the permission.
#define MACPERM_ADD_BY_HAND_VERSION 2703

// The texts of System Settings in the user's language, NULL when the file is not there.
// CFBundleCopyLocalizedString() is no use here: it follows the languages of the calling program, and because the agent has none it gave English in every language.
static CFDictionaryRef macperm_settings_table(void)
{
	static CFDictionaryRef table = NULL;
	static int loaded = 0;
	CFURLRef url;
	CFReadStreamRef stream = NULL;
	CFPropertyListRef content = NULL;
	CFMutableArrayRef languages = NULL;
	CFArrayRef preferred = NULL;
	const void **keys = NULL;
	CFTypeRef found;
	CFIndex i, count;

	if (loaded) { return(table); }
	loaded = 1;

	url = CFURLCreateWithFileSystemPath(NULL, CFSTR("/System/Library/ExtensionKit/Extensions/SecurityPrivacyExtension.appex/Contents/Resources/Localizable.loctable"), kCFURLPOSIXPathStyle, false);
	if (url != NULL) { stream = CFReadStreamCreateWithFile(NULL, url); CFRelease(url); }
	if (stream != NULL)
	{
		if (CFReadStreamOpen(stream)) { content = CFPropertyListCreateWithStream(NULL, stream, 0, kCFPropertyListImmutable, NULL, NULL); CFReadStreamClose(stream); }
		CFRelease(stream);
	}
	if (content == NULL) { return(NULL); }

	if (CFGetTypeID(content) == CFDictionaryGetTypeID() && (count = CFDictionaryGetCount(content)) > 0 &&
		(keys = (const void**)malloc(count * sizeof(void*))) != NULL && (languages = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks)) != NULL)
	{
		// The first one is taken when the file has none of the user's languages. LocProvenance is in the file too and is not a language.
		CFArrayAppendValue(languages, CFSTR("en"));
		CFDictionaryGetKeysAndValues(content, keys, NULL);
		for (i = 0; i < count; ++i)
		{
			if (!CFEqual(keys[i], CFSTR("en")) && !CFEqual(keys[i], CFSTR("LocProvenance"))) { CFArrayAppendValue(languages, keys[i]); }
		}
		preferred = CFBundleCopyLocalizationsForPreferences(languages, NULL);
		if (preferred != NULL && CFArrayGetCount(preferred) > 0)
		{
			found = CFDictionaryGetValue(content, CFArrayGetValueAtIndex(preferred, 0));
			if (found != NULL && CFGetTypeID(found) == CFDictionaryGetTypeID()) { table = (CFDictionaryRef)CFRetain(found); }
		}
	}
	if (preferred != NULL) { CFRelease(preferred); }
	if (languages != NULL) { CFRelease(languages); }
	free(keys);
	CFRelease(content);
	return(table);
}

// A text of System Settings in the user's language, or the fallback when the file or the key is not there. The caller releases it.
static CFStringRef macperm_settings_text(CFStringRef key, CFStringRef fallback)
{
	CFDictionaryRef table = macperm_settings_table();
	CFTypeRef text = table != NULL ? CFDictionaryGetValue(table, key) : NULL;
	return((CFStringRef)CFRetain(text != NULL && CFGetTypeID(text) == CFStringGetTypeID() ? text : fallback));
}

// The pane name as System Settings shows it. Apple renamed the Accessibility pane in macOS 27 and again in 27.3, so it is read from System Settings itself.
static CFStringRef macperm_pane_name(int bit)
{
	static CFStringRef names[2];
	int screen = (bit == MACPERM_SCREEN);

	if (names[screen] != NULL) { return(names[screen]); }
	if (screen) { names[screen] = macperm_settings_text(CFSTR("SCREENANDAUDIOCAPTURE"), macperm_os_version() >= 1500 ? CFSTR("Screen & System Audio Recording") : macperm_texts()->paneScreen); }
	else { names[screen] = macperm_settings_text(CFSTR("ACCESSIBILITY"), macperm_os_version() >= 2700 ? CFSTR("System & App Protection Override") : macperm_texts()->paneInput); }
	return(names[screen]);
}

// One permission: macOS's own request first, then a window of the agent only when macOS showed none or it was closed without the grant.
// While Settings is open after macOS's request, the agent waits without a window. Its own window closes after 15 s, followed by 5 minutes of checks.
// Returns 1 when granted, 0 after Skip or when the time is up.
static int macperm_request(int bit, CFStringRef name, const char *paneUrl, int admin)
{
	const void *axKeys[] = { kAXTrustedCheckOptionPrompt };
	const void *axValues[] = { kCFBooleanTrue };
	CFDictionaryRef axOptions;
	CGWindowID before[MACPERM_WINDOW_MAX], settingsBefore[MACPERM_WINDOW_MAX];
	int beforeCount, settingsCount, requested = 0;
	time_t started = time(NULL);

	if (bit == MACPERM_INPUT && macperm_os_version() >= MACPERM_ADD_BY_HAND_VERSION) { return(macperm_add_dialog(bit, paneUrl, admin)); }
	beforeCount = macperm_list_windows(MACPERM_WINDOW_REQUEST, before, MACPERM_WINDOW_MAX);
	settingsCount = macperm_list_windows(MACPERM_WINDOW_SETTINGS, settingsBefore, MACPERM_WINDOW_MAX);
	if (bit == MACPERM_SCREEN)
	{
		macperm_screen_request();
	}
	else if ((axOptions = CFDictionaryCreate(NULL, axKeys, axValues, 1, &kCFCopyStringDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks)) != NULL)
	{
		AXIsProcessTrustedWithOptions(axOptions);
		CFRelease(axOptions);
	}
	// macOS needs a moment to show its request, and Settings a moment to open
	if (macperm_follow_window(MACPERM_WINDOW_REQUEST, bit, before, beforeCount, 8, &requested)) { return(1); }
	// Without a request from macOS nobody was sent to Settings, so a Settings window left open from the step before does not count.
	// Settings that the request just started gets 10 s instead of 3 s, because its window can come up that late.
	if (macperm_follow_window(MACPERM_WINDOW_SETTINGS, bit, settingsBefore, requested ? 0 : settingsCount, macperm_settings_started(started) ? 40 : 12, NULL)) { return(1); }
	return(macperm_switch_dialog(bit, name, paneUrl, admin));
}

// The window of the agent for one permission, see macperm_request()
static int macperm_switch_dialog(int bit, CFStringRef name, const char *paneUrl, int admin)
{
	const macperm_text_set *t = macperm_texts();
	int preferences = macperm_os_version() < 1300;
	CFStringRef header = CFStringCreateWithFormat(NULL, NULL, t->switchHeader, name);
	CFMutableStringRef text = CFStringCreateMutable(NULL, 0);
	const void *keys[] = { kCFUserNotificationAlertHeaderKey, kCFUserNotificationAlertMessageKey, kCFUserNotificationDefaultButtonTitleKey, kCFUserNotificationAlternateButtonTitleKey };
	const void *values[] = { header, text, t->buttonSkip, preferences ? t->buttonPreferences : t->buttonSettings };
	CFDictionaryRef dict = NULL;
	CFOptionFlags response = 0;
	int answered = 0, granted, skipped;

	if (header != NULL && text != NULL)
	{
		CFStringAppendFormat(text, NULL, preferences ? t->switchPreferences : t->switchSettings, name, macperm_program_text());
		if (!admin) { CFStringAppendFormat(text, NULL, CFSTR(" %@"), t->switchAdmin); }
		CFStringAppendFormat(text, NULL, CFSTR(" %@"), t->switchCloses);
		// Behind meshagent-launcher a switch does not go stale with an agent update, so the last part is left out there
		if (macperm_launcher_pid() == 0) { CFStringAppendFormat(text, NULL, CFSTR("\n\n%@"), t->switchStale); }
		dict = CFDictionaryCreate(NULL, keys, values, 4, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	}
	granted = macperm_run_note(dict, bit, 3, &answered, &response) > 0;

	if (dict != NULL) { CFRelease(dict); }
	if (text != NULL) { CFRelease(text); }
	if (header != NULL) { CFRelease(header); }

	skipped = answered && (response & 0x3) != kCFUserNotificationAlternateResponse;
	if (answered && !skipped) { macperm_show_pane(paneUrl); }
	if (!granted && !skipped) { granted = macperm_poll(bit, 60); }
	return(granted);
}

// Opens the pane and shows the steps to add the program by hand. The window stays until the grant is on or Close is chosen, at most 5 minutes.
// "Choose Apps" would limit the mouse and keyboard to the apps the user picks, so the window names the button that is needed.
static int macperm_add_dialog(int bit, const char *paneUrl, int admin)
{
	const macperm_text_set *t = macperm_texts();
	CFStringRef recent = macperm_settings_text(CFSTR("ACCESSIBILITY_ADD_MENU_RECENTLY_REQUESTED"), CFSTR("Recently Requested"));
	CFStringRef override = macperm_settings_text(CFSTR("ACCESSIBILITY_ADD_BYPASS"), CFSTR("Override System Protections"));
	CFStringRef choose = macperm_settings_text(CFSTR("ACCESSIBILITY_ADD_CHOOSE_APPS"), CFSTR("Choose Apps"));
	CFStringRef okText = macperm_settings_text(CFSTR("BYPASS_APPROVAL_OK"), CFSTR("OK"));
	CFStringRef undo = macperm_settings_text(CFSTR("BYPASS_APPROVAL_UNCONFIRM"), CFSTR("Undo"));
	CFStringRef allow = macperm_settings_text(CFSTR("ACCESSIBILITY_BYPASS_ALLOW"), CFSTR("Allow System & App Protection Override"));
	CFMutableStringRef text = CFStringCreateMutable(NULL, 0);
	CFDictionaryRef dict = NULL;
	CFOptionFlags response = 0;
	int granted, closed = 0;

	if (text != NULL)
	{
		CFStringAppendFormat(text, NULL, CFSTR("%@\n\n"), t->addIntro);
		CFStringAppendFormat(text, NULL, t->addSteps, macperm_program_text(), recent, override, choose, okText, undo, allow);
		CFStringAppend(text, CFSTR("\n\n"));
		if (!admin) { CFStringAppendFormat(text, NULL, CFSTR("%@ "), t->addAdmin); }
		CFStringAppend(text, t->addCloses);
	}
	CFRelease(recent);
	CFRelease(override);
	CFRelease(choose);
	CFRelease(okText);
	CFRelease(undo);
	CFRelease(allow);
	if (text != NULL)
	{
		const void *keys[] = { kCFUserNotificationAlertHeaderKey, kCFUserNotificationAlertMessageKey, kCFUserNotificationDefaultButtonTitleKey };
		const void *values[] = { t->addHeader, text, t->buttonClose };
		dict = CFDictionaryCreate(NULL, keys, values, 3, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
		CFRelease(text);
	}

	macperm_show_pane(paneUrl);
	granted = macperm_run_note(dict, bit, 60, &closed, &response);
	if (dict != NULL) { CFRelease(dict); }
	return(granted < 0 ? macperm_poll(bit, 60) : granted);
}

// The grants are machine-wide, so a standard user can only turn the switches on with an administrator's name and password.
// When the membership cannot be read, the user counts as an administrator, which is how the prompt behaved before.
static int macperm_user_is_admin(void)
{
	struct group entry, *admin = NULL;
	char buf[4096];
	uuid_t user, adminUuid;
	int member = 0;

	if (getgrnam_r("admin", &entry, buf, sizeof(buf), &admin) != 0 || admin == NULL) { return(1); }
	if (mbr_uid_to_uuid(getuid(), user) != 0 || mbr_gid_to_uuid(admin->gr_gid, adminUuid) != 0) { return(1); }
	if (mbr_check_membership(user, adminUuid, &member) != 0) { return(1); }
	return(member != 0);
}

// The first dialog, which names only what is still missing. Returns 1 after Continue.
static int macperm_intro_dialog(int have, int admin)
{
	CFOptionFlags response = kCFUserNotificationCancelResponse;
	const macperm_text_set *t = macperm_texts();
	CFStringRef need = (have & MACPERM_SCREEN) ? t->introInput : (have & MACPERM_INPUT) ? t->introScreen : t->introBoth;
	CFMutableStringRef message = CFStringCreateMutable(NULL, 0);
	if (message == NULL) { return(0); }
	CFStringAppendFormat(message, NULL, need, macperm_program_text());
	CFStringAppendFormat(message, NULL, CFSTR("\n\n%@"), t->introSteps);
	if (!admin) { CFStringAppendFormat(message, NULL, CFSTR(" %@"), t->introAdmin); }

	// "Don't ask again" holds for every user, so a standard user, who cannot grant anything, does not get it
	CFUserNotificationDisplayAlert(300, kCFUserNotificationNoteAlertLevel, NULL, NULL, NULL,
		t->introHeader, message,
		t->buttonContinue, t->buttonNotNow, admin ? t->buttonNever : NULL, &response);
	CFRelease(message);
	response &= 0x3;

	if (response == kCFUserNotificationOtherResponse) { macperm_prefs_flag("noPermissionPrompt", 1); }
	return(response == kCFUserNotificationDefaultResponse);
}

// Returns 0 while another user's session is on the screen, and 1 without a window server session, as before
int macperm_session_on_console(void)
{
	CFDictionaryRef loginSession = CGSessionCopyCurrentDictionary();
	CFTypeRef onConsole;
	int ret = 1;

	if (loginSession == NULL) { return(1); }
	onConsole = CFDictionaryGetValue(loginSession, kCGSessionOnConsoleKey);
	if (onConsole != NULL && CFGetTypeID(onConsole) == CFBooleanGetTypeID()) { ret = CFBooleanGetValue((CFBooleanRef)onConsole); }
	CFRelease(loginSession);
	return(ret);
}

static void* macperm_prompt_thread(void *arg)
{
	int onGrant = (int)(intptr_t)arg;
	int had = macperm_granted();
	int now, have = had;
	int admin;

	if (had == (MACPERM_SCREEN | MACPERM_INPUT) || macperm_prefs_flag("noPermissionPrompt", 0)) { return(NULL); }
	admin = macperm_user_is_admin();
	// A user who is logged in behind another one would find the dialog later, often after the user at the screen turned both switches on, so it waits for this session to be on the screen.
	// The grants are machine-wide, so they are read again after the wait. A Screen Recording grant made meanwhile needs the restart.
	while (!macperm_session_on_console()) { sleep(2); }
	if ((now = macperm_ask_child()) >= 0)
	{
		if ((now & MACPERM_SCREEN) && !(had & MACPERM_SCREEN)) { macperm_screen_done(onGrant); return(NULL); }
		if (now == (MACPERM_SCREEN | MACPERM_INPUT)) { return(NULL); }
		have = now;
	}
	if (macperm_prefs_flag("noPermissionPrompt", 0) || !macperm_intro_dialog(have, admin)) { return(NULL); }

	// One permission at a time, so macOS's own request and the window of the agent never pile up.
	// Screen Recording comes last, because its grant only works in a new process, and the restart also closes macOS's request.
	if (!(have & MACPERM_INPUT)) { macperm_request(MACPERM_INPUT, macperm_pane_name(MACPERM_INPUT), "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility", admin); }
	if (!(had & MACPERM_SCREEN))
	{
		// Screen Recording can also be turned on during the step before
		if (macperm_is_on(MACPERM_SCREEN) || macperm_request(MACPERM_SCREEN, macperm_pane_name(MACPERM_SCREEN), "x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture", admin)) { macperm_screen_done(onGrant); }
	}
	return(NULL);
}

void macperm_prompt_start(int onGrant)
{
	pthread_t t;
	g_macpermOnGrant = onGrant;
	macperm_notice_start();
	if (pthread_create(&t, NULL, macperm_prompt_thread, (void*)(intptr_t)onGrant) == 0) { pthread_detach(t); }
}

static void* macperm_watch_thread(void *arg)
{
	if (macperm_poll(MACPERM_SCREEN, 60)) { macperm_screen_done((int)(intptr_t)arg); }
	__sync_lock_release(&g_macpermWatching);
	return(NULL);
}

// A session's capture can make macOS ask for Screen Recording by itself, also after "Not now" or "Don't ask again".
// That grant needs a new process as well, so a session without Screen Recording checks for it for 5 minutes, without any window.
void macperm_watch_start(void)
{
	pthread_t t;
	if (g_macpermOnGrant == 0 || (macperm_granted() & MACPERM_SCREEN)) { return; }
	if (!__sync_bool_compare_and_swap(&g_macpermWatching, 0, 1)) { return; }
	if (pthread_create(&t, NULL, macperm_watch_thread, (void*)(intptr_t)g_macpermOnGrant) == 0) { pthread_detach(t); }
	else { __sync_lock_release(&g_macpermWatching); }
}
