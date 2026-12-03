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

#ifndef MAC_SCK_H_
#define MAC_SCK_H_

#include <CoreGraphics/CoreGraphics.h>
#include <sys/qos.h>

// The QoS class of the frame loop and of the stream's queue. Default, so the agent stays behind local apps that need the CPU.
// On Apple Silicon the loop then runs partly on efficiency cores, where the JPEG encode took 1.6 to 2 times as long on an M2.
// A build that puts the remote picture first can pass -DKVM_QOS_CLASS=QOS_CLASS_USER_INITIATED.
#ifndef KVM_QOS_CLASS
#define KVM_QOS_CLASS QOS_CLASS_DEFAULT
#endif

struct tileFrame_t;
struct kvmArea_t;

// The most displays that are captured at once
#define KVM_SCK_MAX 16

// 0 before macOS 12.3, which has no ScreenCaptureKit
int kvm_sck_available(void);

// Starts a ScreenCaptureKit stream for each of the count areas, at most one frame per intervalMs, and returns 0 when all run.
// The frames make up one picture of width x height pixels. A single area that is the whole picture is handed out as the stream delivers it, several are copied into the picture.
int kvm_sck_start(const struct kvmArea_t *areas, int count, int width, int height, int intervalMs);

// Changes the interval of the running streams and returns 0 when all took it
int kvm_sck_set_interval(int intervalMs);

// Describes the newest changed picture in *frame. Its pixels stay valid until the next take that returns 1, or kvm_sck_stop().
// Returns 1 for a new picture, 0 when no stream had a new frame within timeoutMs, -1 when a stream stopped.
int kvm_sck_take_frame(struct tileFrame_t *frame, int timeoutMs);

// Describes the picture taken last once more, and returns 0 when there is none
int kvm_sck_last_frame(struct tileFrame_t *frame);

void kvm_sck_stop(void);

#endif
