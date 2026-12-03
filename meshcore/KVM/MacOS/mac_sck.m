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


// ScreenCaptureKit delivers a frame only when the screen changed, at most one per minimumFrameInterval, so the frame loop no longer captures and checks unchanged screens.
// With one display the frame loop compares and encodes the stream's own BGRA pixel buffer in place, so a frame is neither converted nor copied.
// A stream captures one display, so all displays take a stream each, whose frames are copied into one picture.

#import <ScreenCaptureKit/ScreenCaptureKit.h>
#include <pthread.h>
#include "mac_tile.h"
#include "mac_sck.h"

// The makefile builds for macOS 10.15 and 11, and ScreenCaptureKit is weak-linked: its classes are there from macOS 12.3.
// On an older macOS they are nil, which kvm_sck_available() reports, so the availability warnings are silenced.
#pragma clang diagnostic ignored "-Wunguarded-availability-new"

static pthread_mutex_t g_sckLock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_sckReady = PTHREAD_COND_INITIALIZER;
static CVPixelBufferRef g_sckPending[KVM_SCK_MAX];	// The newest frame of each stream that the loop has not taken yet
static CVPixelBufferRef g_sckHeld = NULL;			// With a single stream, the frame the loop took last, locked for reading, touched by the loop's thread only
static int g_sckRunning = 0;
static int g_sckFailed = 0;
static int g_sckCount = 0;
static SCStream *g_sckStreams[KVM_SCK_MAX];
static id g_sckOutputs[KVM_SCK_MAX];
static SCStreamConfiguration *g_sckConfigs[KVM_SCK_MAX]; // Kept because a new frame interval is set by updating the whole configuration
static struct kvmArea_t g_sckAreas[KVM_SCK_MAX];
static unsigned char *g_sckPicture = NULL;			// With several streams, the picture their frames are copied into, as BGRX rows without padding
static int g_sckPictureWidth = 0;
static int g_sckPictureHeight = 0;
static int g_sckPictureReady = 0;

@interface KvmStreamOutput : NSObject <SCStreamOutput, SCStreamDelegate>
{
@public
	int streamIndex;	// The stream's place in g_sckStreams
}
@end

@implementation KvmStreamOutput

- (void)stream:(SCStream *)stream didOutputSampleBuffer:(CMSampleBufferRef)sample ofType:(SCStreamOutputType)type
{
	CFArrayRef infos;
	NSDictionary *info;
	CVPixelBufferRef px;

	if (type != SCStreamOutputTypeScreen) { return; }

	// Only a complete frame holds a new picture, idle ones mean nothing changed
	infos = CMSampleBufferGetSampleAttachmentsArray(sample, false);
	if (infos == NULL || CFArrayGetCount(infos) == 0) { return; }
	info = (__bridge NSDictionary *)CFArrayGetValueAtIndex(infos, 0);
	if ([info[SCStreamFrameInfoStatus] integerValue] != SCFrameStatusComplete) { return; }
	if ((px = CMSampleBufferGetImageBuffer(sample)) == NULL) { return; }

	// A frame the loop has not taken yet is replaced, so the stream never waits on the loop and the loop gets the newest picture
	pthread_mutex_lock(&g_sckLock);
	if (g_sckRunning && streamIndex < g_sckCount)
	{
		if (g_sckPending[streamIndex] != NULL) { CVPixelBufferRelease(g_sckPending[streamIndex]); }
		g_sckPending[streamIndex] = CVPixelBufferRetain(px);
		pthread_cond_signal(&g_sckReady);
	}
	pthread_mutex_unlock(&g_sckLock);
}

- (void)stream:(SCStream *)stream didStopWithError:(NSError *)error
{
	pthread_mutex_lock(&g_sckLock);
	g_sckFailed = 1;
	pthread_cond_signal(&g_sckReady);
	pthread_mutex_unlock(&g_sckLock);
}

@end

int kvm_sck_available(void)
{
	return(NSClassFromString(@"SCStream") != nil && NSClassFromString(@"SCShareableContent") != nil);
}

int kvm_sck_start(const struct kvmArea_t *areas, int count, int width, int height, int intervalMs)
{
	__block NSArray<SCDisplay *> *displays = nil;
	SCDisplay *targets[KVM_SCK_MAX];
	dispatch_semaphore_t done = dispatch_semaphore_create(0);
	dispatch_queue_t queue;
	int i;

	kvm_sck_stop();
	if (count < 1 || count > KVM_SCK_MAX) { return(-1); }

	[SCShareableContent getShareableContentWithCompletionHandler:^(SCShareableContent *content, NSError *error) {
		displays = content.displays;
		dispatch_semaphore_signal(done);
	}];
	if (dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC)) != 0 || displays == nil) { return(-1); }
	for (i = 0; i < count; ++i)
	{
		targets[i] = nil;
		for (SCDisplay *d in displays) { if (d.displayID == areas[i].display) { targets[i] = d; } }
		if (targets[i] == nil) { return(-1); }
	}

	if (count > 1)
	{
		if ((g_sckPicture = (unsigned char *)calloc((size_t)width * (size_t)height, 4)) == NULL) { return(-1); }
		g_sckPictureWidth = width;
		g_sckPictureHeight = height;
		g_sckPictureReady = 0;
	}

	pthread_mutex_lock(&g_sckLock);
	g_sckFailed = 0;
	g_sckRunning = 1;
	g_sckCount = count;
	memcpy(g_sckAreas, areas, (size_t)count * sizeof(struct kvmArea_t));
	pthread_mutex_unlock(&g_sckLock);

	queue = dispatch_queue_create("meshagent.kvm.sck", dispatch_queue_attr_make_with_qos_class(DISPATCH_QUEUE_SERIAL, KVM_QOS_CLASS, 0));
	for (i = 0; i < count; ++i)
	{
		__block int started = -1;
		KvmStreamOutput *output;
		SCStreamConfiguration *config = [[SCStreamConfiguration alloc] init];

		config.width = (size_t)areas[i].width;
		config.height = (size_t)areas[i].height;
		config.pixelFormat = kCVPixelFormatType_32BGRA;
		config.colorSpaceName = kCGColorSpaceSRGB; // The JPEG carries no profile, so a viewer reads it as sRGB
		config.showsCursor = NO; // The viewer draws the pointer from the shape mac_cursor.c sends
		config.minimumFrameInterval = CMTimeMake(intervalMs, 1000);
		config.queueDepth = 3; // The loop holds at most two of them, the one it works on and the newest

		output = [[KvmStreamOutput alloc] init];
		output->streamIndex = i;
		g_sckConfigs[i] = config;
		g_sckOutputs[i] = output;
		g_sckStreams[i] = [[SCStream alloc] initWithFilter:[[SCContentFilter alloc] initWithDisplay:targets[i] excludingWindows:@[]] configuration:config delegate:output];
		if (![g_sckStreams[i] addStreamOutput:output type:SCStreamOutputTypeScreen sampleHandlerQueue:queue error:nil])
		{
			kvm_sck_stop();
			return(-1);
		}

		[g_sckStreams[i] startCaptureWithCompletionHandler:^(NSError *error) {
			started = (error == nil) ? 0 : -1;
			dispatch_semaphore_signal(done);
		}];
		if (dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC)) != 0) { started = -1; }
		if (started != 0)
		{
			kvm_sck_stop();
			return(-1);
		}
	}
	return(0);
}

int kvm_sck_set_interval(int intervalMs)
{
	int i;

	if (g_sckCount == 0) { return(-1); }
	for (i = 0; i < g_sckCount; ++i)
	{
		__block int updated = -1;
		dispatch_semaphore_t done = dispatch_semaphore_create(0);

		if (g_sckStreams[i] == nil || g_sckConfigs[i] == nil) { return(-1); }
		g_sckConfigs[i].minimumFrameInterval = CMTimeMake(intervalMs, 1000);
		[g_sckStreams[i] updateConfiguration:g_sckConfigs[i] completionHandler:^(NSError *error) {
			updated = (error == nil) ? 0 : -1;
			dispatch_semaphore_signal(done);
		}];
		if (dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC)) != 0 || updated != 0) { return(-1); }
	}
	return(0);
}

static void sck_release_held(void)
{
	if (g_sckHeld == NULL) { return; }
	CVPixelBufferUnlockBaseAddress(g_sckHeld, kCVPixelBufferLock_ReadOnly);
	CVPixelBufferRelease(g_sckHeld);
	g_sckHeld = NULL;
}

// Copies a stream's frame to its area of the picture. A frame that came smaller than its area leaves the rest as it was
static void sck_copy_to_picture(CVPixelBufferRef px, const struct kvmArea_t *area)
{
	const unsigned char *src;
	size_t srcStride;
	int w, h, r;

	if (CVPixelBufferLockBaseAddress(px, kCVPixelBufferLock_ReadOnly) != kCVReturnSuccess) { return; }
	src = (const unsigned char *)CVPixelBufferGetBaseAddress(px);
	srcStride = CVPixelBufferGetBytesPerRow(px);
	w = (int)CVPixelBufferGetWidth(px);
	h = (int)CVPixelBufferGetHeight(px);
	if (w > area->width) { w = area->width; }
	if (h > area->height) { h = area->height; }
	if (w > g_sckPictureWidth - area->x) { w = g_sckPictureWidth - area->x; }
	if (h > g_sckPictureHeight - area->y) { h = g_sckPictureHeight - area->y; }
	if (src != NULL && w > 0)
	{
		for (r = 0; r < h; ++r)
		{
			memcpy(g_sckPicture + ((size_t)(area->y + r) * (size_t)g_sckPictureWidth + (size_t)area->x) * 4, src + (size_t)r * srcStride, (size_t)w * 4);
		}
	}
	CVPixelBufferUnlockBaseAddress(px, kCVPixelBufferLock_ReadOnly);
}

int kvm_sck_take_frame(struct tileFrame_t *frame, int timeoutMs)
{
	// A relative wait, because a deadline on the wall clock moves when the clock is set
	struct timespec wait = { timeoutMs / 1000, (long)(timeoutMs % 1000) * 1000000L };
	CVPixelBufferRef taken[KVM_SCK_MAX];
	int i, count, any = 0, stopped;

	pthread_mutex_lock(&g_sckLock);
	count = g_sckCount;
	for (i = 0; i < count; ++i) { if (g_sckPending[i] != NULL) { any = 1; } }
	if (!any && !g_sckFailed && g_sckRunning) { pthread_cond_timedwait_relative_np(&g_sckReady, &g_sckLock, &wait); }
	stopped = g_sckFailed || !g_sckRunning;
	any = 0;
	for (i = 0; i < count; ++i)
	{
		taken[i] = stopped ? NULL : g_sckPending[i];
		if (taken[i] != NULL) { g_sckPending[i] = NULL; any = 1; }
	}
	pthread_mutex_unlock(&g_sckLock);

	if (stopped) { return(-1); }
	if (!any) { return(0); }

	if (count == 1)
	{
		// The frame taken before stays held until here, so kvm_sck_last_frame() can hand it out while the screen is still
		sck_release_held();
		if (CVPixelBufferLockBaseAddress(taken[0], kCVPixelBufferLock_ReadOnly) != kCVReturnSuccess) { CVPixelBufferRelease(taken[0]); return(0); }
		g_sckHeld = taken[0];
		return(kvm_sck_last_frame(frame));
	}

	// The areas are only written by kvm_sck_start() on this thread, so they are read without the lock
	for (i = 0; i < count; ++i)
	{
		if (taken[i] == NULL) { continue; }
		sck_copy_to_picture(taken[i], &g_sckAreas[i]);
		CVPixelBufferRelease(taken[i]);
	}
	g_sckPictureReady = 1;
	return(kvm_sck_last_frame(frame));
}

int kvm_sck_last_frame(struct tileFrame_t *frame)
{
	if (g_sckPicture != NULL)
	{
		if (!g_sckPictureReady) { return(0); }
		frame->pixels = g_sckPicture;
		frame->stride = (size_t)g_sckPictureWidth * 4;
		frame->bytesPerPixel = 4;
		frame->width = g_sckPictureWidth;
		frame->height = g_sckPictureHeight;
		frame->format = JCS_EXT_BGRX;
		return(1);
	}
	if (g_sckHeld == NULL) { return(0); }

	// 32BGRA lies in memory as blue, green, red and alpha, which libjpeg-turbo reads as BGRX
	frame->pixels = (const unsigned char *)CVPixelBufferGetBaseAddress(g_sckHeld);
	frame->stride = CVPixelBufferGetBytesPerRow(g_sckHeld);
	frame->bytesPerPixel = 4;
	frame->width = (int)CVPixelBufferGetWidth(g_sckHeld);
	frame->height = (int)CVPixelBufferGetHeight(g_sckHeld);
	frame->format = JCS_EXT_BGRX;
	if (frame->pixels == NULL) { sck_release_held(); return(0); }
	return(1);
}

void kvm_sck_stop(void)
{
	int i;

	for (i = 0; i < KVM_SCK_MAX; ++i)
	{
		SCStream *stream = g_sckStreams[i];
		if (stream != nil)
		{
			dispatch_semaphore_t done = dispatch_semaphore_create(0);
			[stream stopCaptureWithCompletionHandler:^(NSError *error) { dispatch_semaphore_signal(done); }];
			dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC));
		}
		g_sckStreams[i] = nil;
		g_sckOutputs[i] = nil;
		g_sckConfigs[i] = nil;
	}

	pthread_mutex_lock(&g_sckLock);
	g_sckRunning = 0;
	g_sckCount = 0;
	for (i = 0; i < KVM_SCK_MAX; ++i)
	{
		if (g_sckPending[i] != NULL) { CVPixelBufferRelease(g_sckPending[i]); g_sckPending[i] = NULL; }
	}
	pthread_mutex_unlock(&g_sckLock);
	sck_release_held();
	free(g_sckPicture);
	g_sckPicture = NULL;
	g_sckPictureWidth = g_sckPictureHeight = 0;
	g_sckPictureReady = 0;
}
