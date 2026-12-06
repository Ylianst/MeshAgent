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

#ifndef KVM_SCALE_H
#define KVM_SCALE_H

// Scaling of a captured picture to the size a viewer asked for. Plain C that the capture code of every platform can include,
// and all functions are static inline. The only platform call and the only state of its own are in kvm_scale_simd().

#include <stdlib.h>
#include <string.h>
#include <stddef.h>

// SSE2 or NEON for 4 byte pixels. Where every CPU of the target has them they are always used.
// 32-bit x86 and 32-bit ARM builds compile the SIMD functions for them anyway, and kvm_scale_simd() checks the CPU at run time.
// KVM_SCALE_TARGET lets those functions use the instructions without a build flag. clang's 32-bit ARM NEON crashed the compiler, so that is gcc only.
#if defined(_M_X64) || defined(__x86_64__) || defined(__SSE2__) || (defined(_M_IX86_FP) && _M_IX86_FP >= 2)
#include <emmintrin.h>
#define KVM_SCALE_SSE2
#define KVM_SCALE_SIMD_ALWAYS
#elif defined(_M_ARM64)
#include <arm64_neon.h>
#define KVM_SCALE_NEON
#define KVM_SCALE_SIMD_ALWAYS
#elif defined(__aarch64__) || (defined(__arm__) && defined(__ARM_NEON))
#include <arm_neon.h>
#define KVM_SCALE_NEON
#define KVM_SCALE_SIMD_ALWAYS
#elif defined(_M_IX86)
#include <emmintrin.h>
#include <intrin.h>
#define KVM_SCALE_SSE2
#elif defined(__i386__) && defined(__GNUC__)
#include <emmintrin.h>
#define KVM_SCALE_SSE2
#define KVM_SCALE_TARGET __attribute__((target("sse2")))
#elif defined(__arm__) && defined(__linux__) && defined(__GNUC__) && !defined(__clang__) && __GNUC__ >= 8 && defined(__ARM_FP)
#include <arm_neon.h>
#include <sys/auxv.h>
#define KVM_SCALE_NEON
#define KVM_SCALE_TARGET __attribute__((target("fpu=neon")))
#endif
#ifndef KVM_SCALE_TARGET
#define KVM_SCALE_TARGET
#endif
#if defined(KVM_SCALE_SSE2) || defined(KVM_SCALE_NEON)
#define KVM_SCALE_SIMD
#endif

// 1 when the SSE2 or NEON functions can run on this CPU
static inline int kvm_scale_simd(void)
{
#if defined(KVM_SCALE_SIMD_ALWAYS)
	return 1;
#elif defined(KVM_SCALE_SIMD)
	// Asked once, because cpuid is slow in a virtual machine. A second thread that also asks stores the same value.
	static volatile int has = -1;
	if (has < 0)
	{
#if defined(_M_IX86)
		int r[4];
		__cpuid(r, 1);
		has = (r[3] >> 26) & 1;
#elif defined(KVM_SCALE_SSE2)
		has = __builtin_cpu_supports("sse2") ? 1 : 0;
#else
		has = (getauxval(AT_HWCAP) & (1UL << 12)) ? 1 : 0;	// HWCAP_NEON
#endif
	}
	return has;
#else
	return 0;
#endif
}

// The source pixels one scaled column or row shows: count of them from start, each with the part of it that lies inside the scaled pixel.
// The parts are weights that add up to KVM_SCALE_ONE, with max entries for every column or row.
typedef struct kvm_scale_taps
{
	int *start;
	int *count;
	unsigned short *weight;
	int max;
	int src;	// The source pixels the lists read, and the scaled pixels they are used for
	int dst;
	int ratioSrc;	// The sizes the lists were made for, which is whole groups after kvm_scale_taps_build_factor()
	int ratioDst;
	// When src / dst is P / Q in lowest terms with P 2, 4 or 8, every weight is a whole multiple of KVM_SCALE_ONE / P.
	// The lists then repeat every Q scaled pixels with P more source pixels, and these hold the first Q with the weights divided by KVM_SCALE_ONE / P.
	// period is Q, or 0 when the lists do not repeat that way.
	int period;
	int periodSrc;
	int periodTaps;
	int periodShift;
	int periodStart[8];
	unsigned short periodWeight[8][8];
	int fixed;	// The fixed path of kvm_scale_rect() that fits the lists, or 0
} kvm_scale_taps;
#define KVM_SCALE_ONE 4096
#define KVM_SCALE_CHUNK 32
#define KVM_SCALE_FIXED_4TO3 1
#define KVM_SCALE_FIXED_8TO7 2
#define KVM_SCALE_FIXED_8TO5 3
#define KVM_SCALE_FIXED_8TO3 4

static inline void kvm_scale_taps_free(kvm_scale_taps *t)
{
	free(t->start);
	free(t->count);
	free(t->weight);
	memset(t, 0, sizeof(*t));
}

// The fixed path of kvm_scale_rect() that fits the lists, or 0. Every period of them is the same as the first, which kvm_scale_taps_period() checks.
static inline int kvm_scale_fixed_kind(const kvm_scale_taps *t)
{
	static const int start4to3[3] = { 0, 1, 2 }, count4to3[3] = { 2, 2, 2 };
	static const int start8to7[7] = { 0, 1, 2, 3, 4, 5, 6 }, count8to7[7] = { 2, 2, 2, 2, 2, 2, 2 };
	static const int start8to5[5] = { 0, 1, 3, 4, 6 }, count8to5[5] = { 2, 3, 2, 3, 2 };
	static const int start8to3[3] = { 0, 2, 5 }, count8to3[3] = { 3, 4, 3 };
	const int *start, *count;
	int kind, k;

	if (t->period == 3 && t->periodSrc == 4) { kind = KVM_SCALE_FIXED_4TO3; start = start4to3; count = count4to3; }
	else if (t->period == 7 && t->periodSrc == 8) { kind = KVM_SCALE_FIXED_8TO7; start = start8to7; count = count8to7; }
	else if (t->period == 5 && t->periodSrc == 8) { kind = KVM_SCALE_FIXED_8TO5; start = start8to5; count = count8to5; }
	else if (t->period == 3 && t->periodSrc == 8) { kind = KVM_SCALE_FIXED_8TO3; start = start8to3; count = count8to3; }
	else { return 0; }
	for (k = 0; k < t->period; k++) { if (t->periodStart[k] != start[k] || t->count[k] != count[k]) { return 0; } }
	return kind;
}

// Sets the period fields of t from its lists, or period to 0 when the ratio is not P / Q with P 2, 4 or 8.
// Every entry is checked against the first period, so the fast path never shows anything the lists would not.
static inline void kvm_scale_taps_period(kvm_scale_taps *t)
{
	int a = t->src, b = t->dst, r, p, q, d, k, unit, taps = 0, shift;

	t->period = 0;
	t->fixed = 0;
	while (b != 0) { r = a % b; a = b; b = r; }
	p = t->src / a;
	q = t->dst / a;
	if (p == 2) { shift = 1; } else if (p == 4) { shift = 2; } else if (p == 8) { shift = 3; } else { return; }
	if (q > 8) { return; }
	unit = KVM_SCALE_ONE / p;
	for (d = 0; d < q; d++) { if (t->count[d] > taps) { taps = t->count[d]; } }
	if (taps > 8) { return; }
	memset(t->periodWeight, 0, sizeof(t->periodWeight));
	for (d = 0; d < t->dst; d++)
	{
		const unsigned short *w = t->weight + (size_t)d * (size_t)t->max;
		int phase = d % q;
		if (d < q) { t->periodStart[d] = t->start[d]; }
		if (t->start[d] != (d / q) * p + t->periodStart[phase] || t->count[d] != t->count[phase]) { return; }
		for (k = 0; k < t->count[d]; k++)
		{
			if (w[k] % unit != 0) { return; }
			if (d < q) { t->periodWeight[d][k] = (unsigned short)(w[k] / unit); }
			else if (w[k] / unit != t->periodWeight[phase][k]) { return; }
		}
	}
	t->periodSrc = p;
	t->periodTaps = taps;
	t->periodShift = shift;
	t->period = q;
	t->fixed = kvm_scale_fixed_kind(t);
}

// Fills t for src source pixels shown by dst scaled pixels, and returns 1 when the lists could not be allocated
static inline int kvm_scale_taps_build(kvm_scale_taps *t, int src, int dst)
{
	int d, k;

	if (t->start != NULL && t->src == src && t->dst == dst && t->ratioSrc == src && t->ratioDst == dst) { return 0; }
	kvm_scale_taps_free(t);
	if (src <= 0 || dst <= 0) { return 1; }
	t->max = (src + dst - 1) / dst + 1;
	t->start = (int *)malloc(sizeof(int) * (size_t)dst);
	t->count = (int *)malloc(sizeof(int) * (size_t)dst);
	t->weight = (unsigned short *)malloc(sizeof(unsigned short) * (size_t)dst * (size_t)t->max);
	if (t->start == NULL || t->count == NULL || t->weight == NULL) { kvm_scale_taps_free(t); return 1; }
	for (d = 0; d < dst; d++)
	{
		// In units of 1 / dst of a source pixel, scaled pixel d covers lo up to hi, and source pixel j covers j * dst up to (j + 1) * dst
		long long lo = (long long)d * src, hi = lo + src;
		int first = (int)(lo / dst), last = (int)((hi - 1) / dst);
		unsigned short *w = t->weight + (size_t)d * (size_t)t->max;
		int sum = 0, big = 0;
		for (k = 0; k <= last - first; k++)
		{
			long long a = (long long)(first + k) * dst, b = a + dst;
			long long part = (b < hi ? b : hi) - (a > lo ? a : lo);
			w[k] = (unsigned short)(part * KVM_SCALE_ONE / src);
			sum += w[k];
			if (w[k] > w[big]) { big = k; }
		}
		// The rounding goes to the source pixel that fills the most, so the weights add up to exactly KVM_SCALE_ONE
		w[big] = (unsigned short)(w[big] + KVM_SCALE_ONE - sum);
		t->start[d] = first;
		t->count[d] = last - first + 1;
	}
	t->src = t->ratioSrc = src;
	t->dst = t->ratioDst = dst;
	kvm_scale_taps_period(t);
	return 0;
}

// The source pixels that dst scaled pixels show at a scaling of factor / 1024, at most srcMax.
// Taken from the factor and not from the two sizes, so the picture matches a position that is divided by the factor.
static inline int kvm_scale_span(int dst, int factor, int srcMax)
{
	int span = (int)(((long long)dst * 1024 + factor / 2) / factor);
	return (span > srcMax) ? srcMax : (span < 1 ? 1 : span);
}

// Sets d0 and d1 to the first and one past the last scaled pixel that the source pixels s0 up to s1 take part in
static inline void kvm_scale_range(const kvm_scale_taps *t, int s0, int s1, int *d0, int *d1)
{
	if (s0 < 0) { s0 = 0; }
	if (s1 > t->src) { s1 = t->src; }
	if (s0 >= s1) { *d0 = *d1 = 0; return; }
	*d0 = (int)((long long)s0 * t->ratioDst / t->ratioSrc);
	*d1 = (int)(((long long)s1 * t->ratioDst + t->ratioSrc - 1) / t->ratioSrc);
	if (*d1 > t->dst) { *d1 = t->dst; }
}

// kvm_scale_taps_build() for dst scaled pixels at a scaling of factor / 1024, from at most srcMax source pixels.
// When the factor is exactly Q / P with P 4 or 8, the lists are made for whole groups of P source and Q scaled pixels and the first dst are used.
// They then repeat also when the picture is not a whole number of groups, and the ratio is the factor itself.
static inline int kvm_scale_taps_build_factor(kvm_scale_taps *t, int dst, int factor, int srcMax)
{
	int a = factor, b = 1024, r, p, q, groups, used;

	if (dst <= 0 || factor <= 0) { return kvm_scale_taps_build(t, kvm_scale_span(dst, factor > 0 ? factor : 1, srcMax), dst); }
	while (b != 0) { r = a % b; a = b; b = r; }
	q = factor / a;
	p = 1024 / a;
	groups = (dst + q - 1) / q;
	// The source pixels the first dst entries read. More than the picture has only happens when dst was not rounded down.
	used = (int)(((long long)dst * p + q - 1) / q);
	if ((p != 4 && p != 8) || groups * q == dst || used > srcMax) { return kvm_scale_taps_build(t, kvm_scale_span(dst, factor, srcMax), dst); }
	if (t->start != NULL && t->src == used && t->dst == dst && t->ratioSrc == groups * p && t->ratioDst == groups * q) { return 0; }
	if (kvm_scale_taps_build(t, groups * p, groups * q) != 0) { return 1; }
	t->src = used;
	t->dst = dst;
	return 0;
}

#if defined(KVM_SCALE_SIMD)
// The SIMD part of kvm_scale_half_row() for 4 byte pixels. Returns how many of the n pixels it wrote, the rest is left to the plain loop.
static inline KVM_SCALE_TARGET int kvm_scale_half_row4(const unsigned char *p, const unsigned char *q, unsigned char *out, int n)
{
	int k = 0;
#if defined(KVM_SCALE_SSE2)
	const __m128i zero = _mm_setzero_si128();
	for (; k + 4 <= n; k += 4, p += 32, q += 32, out += 16)
	{
		__m128i a0 = _mm_loadu_si128((const __m128i *)p), a1 = _mm_loadu_si128((const __m128i *)(p + 16));
		__m128i b0 = _mm_loadu_si128((const __m128i *)q), b1 = _mm_loadu_si128((const __m128i *)(q + 16));
		// 16 bit sums of the two rows, two source pixels in each register
		__m128i v0 = _mm_add_epi16(_mm_unpacklo_epi8(a0, zero), _mm_unpacklo_epi8(b0, zero));
		__m128i v1 = _mm_add_epi16(_mm_unpackhi_epi8(a0, zero), _mm_unpackhi_epi8(b0, zero));
		__m128i v2 = _mm_add_epi16(_mm_unpacklo_epi8(a1, zero), _mm_unpacklo_epi8(b1, zero));
		__m128i v3 = _mm_add_epi16(_mm_unpackhi_epi8(a1, zero), _mm_unpackhi_epi8(b1, zero));
		// The second pixel of each register is added to the first, which gives one scaled pixel in the low half
		v0 = _mm_add_epi16(v0, _mm_srli_si128(v0, 8));
		v1 = _mm_add_epi16(v1, _mm_srli_si128(v1, 8));
		v2 = _mm_add_epi16(v2, _mm_srli_si128(v2, 8));
		v3 = _mm_add_epi16(v3, _mm_srli_si128(v3, 8));
		v0 = _mm_srli_epi16(_mm_unpacklo_epi64(v0, v1), 2);
		v2 = _mm_srli_epi16(_mm_unpacklo_epi64(v2, v3), 2);
		_mm_storeu_si128((__m128i *)out, _mm_packus_epi16(v0, v2));
	}
#elif defined(KVM_SCALE_NEON)
	for (; k + 8 <= n; k += 8, p += 64, q += 64, out += 32)
	{
		// One register for each byte of 16 source pixels, added in pairs and then with the row below
		uint8x16x4_t a = vld4q_u8(p), b = vld4q_u8(q);
		uint8x8x4_t o;
		o.val[0] = vshrn_n_u16(vaddq_u16(vpaddlq_u8(a.val[0]), vpaddlq_u8(b.val[0])), 2);
		o.val[1] = vshrn_n_u16(vaddq_u16(vpaddlq_u8(a.val[1]), vpaddlq_u8(b.val[1])), 2);
		o.val[2] = vshrn_n_u16(vaddq_u16(vpaddlq_u8(a.val[2]), vpaddlq_u8(b.val[2])), 2);
		o.val[3] = vshrn_n_u16(vaddq_u16(vpaddlq_u8(a.val[3]), vpaddlq_u8(b.val[3])), 2);
		vst4_u8(out, o);
	}
#endif
	return k;
}
#endif

// Writes n pixels, each the average of a 2x2 block from the rows p and q, every byte of a pixel on its own.
// Rounded down, which is what the weighted average gives when all four weights are the same.
static inline void kvm_scale_half_row(const unsigned char *p, const unsigned char *q, unsigned char *out, int n, int bpp, int simd)
{
	int k = 0, c;

#if defined(KVM_SCALE_SIMD)
	if (bpp == 4 && simd)
	{
		k = kvm_scale_half_row4(p, q, out, n);
		p += 8 * k;
		q += 8 * k;
		out += 4 * k;
	}
#else
	(void)simd;
#endif
	for (; k < n; k++, p += 2 * bpp, q += 2 * bpp, out += bpp)
	{
		for (c = 0; c < bpp; c++) { out[c] = (unsigned char)((p[c] + p[c + bpp] + q[c] + q[c + bpp]) >> 2); }
	}
}

#if defined(KVM_SCALE_SIMD)
// The SIMD part of kvm_scale_eighth_row() for 4 byte pixels. Returns how many of the n pixels it wrote, the rest is left to the plain loop.
static inline KVM_SCALE_TARGET int kvm_scale_eighth_row4(const unsigned char *p, ptrdiff_t srcStride, unsigned char *out, int n)
{
	int k = 0, j;
#if defined(KVM_SCALE_SSE2)
	const __m128i zero = _mm_setzero_si128();
	for (; k + 2 <= n; k += 2, p += 64, out += 8)
	{
		const unsigned char *r = p;
		__m128i s0 = zero, s1 = zero;
		// Each sum holds two pixel slots, and every slot adds 4 source pixels of 8 rows, at most 8160
		for (j = 0; j < 8; j++, r += srcStride)
		{
			__m128i a = _mm_loadu_si128((const __m128i *)r), b = _mm_loadu_si128((const __m128i *)(r + 16));
			__m128i c = _mm_loadu_si128((const __m128i *)(r + 32)), d = _mm_loadu_si128((const __m128i *)(r + 48));
			s0 = _mm_add_epi16(s0, _mm_add_epi16(_mm_add_epi16(_mm_unpacklo_epi8(a, zero), _mm_unpackhi_epi8(a, zero)), _mm_add_epi16(_mm_unpacklo_epi8(b, zero), _mm_unpackhi_epi8(b, zero))));
			s1 = _mm_add_epi16(s1, _mm_add_epi16(_mm_add_epi16(_mm_unpacklo_epi8(c, zero), _mm_unpackhi_epi8(c, zero)), _mm_add_epi16(_mm_unpacklo_epi8(d, zero), _mm_unpackhi_epi8(d, zero))));
		}
		// The two slots of a sum are added, so the low half holds the first scaled pixel and the high half the second
		s0 = _mm_add_epi16(_mm_unpacklo_epi64(s0, s1), _mm_unpackhi_epi64(s0, s1));
		_mm_storel_epi64((__m128i *)out, _mm_packus_epi16(_mm_srli_epi16(s0, 6), zero));
	}
#elif defined(KVM_SCALE_NEON)
	for (; k + 2 <= n; k += 2, p += 64, out += 8)
	{
		const unsigned char *r = p;
		uint16x8_t s0 = vdupq_n_u16(0), s1 = vdupq_n_u16(0);
		for (j = 0; j < 8; j++, r += srcStride)
		{
			uint8x16_t a = vld1q_u8(r), b = vld1q_u8(r + 16), c = vld1q_u8(r + 32), d = vld1q_u8(r + 48);
			s0 = vaddq_u16(s0, vaddq_u16(vaddl_u8(vget_low_u8(a), vget_high_u8(a)), vaddl_u8(vget_low_u8(b), vget_high_u8(b))));
			s1 = vaddq_u16(s1, vaddq_u16(vaddl_u8(vget_low_u8(c), vget_high_u8(c)), vaddl_u8(vget_low_u8(d), vget_high_u8(d))));
		}
		vst1_u8(out, vshrn_n_u16(vcombine_u16(vadd_u16(vget_low_u16(s0), vget_high_u16(s0)), vadd_u16(vget_low_u16(s1), vget_high_u16(s1))), 6));
	}
#endif
	return k;
}
#endif

// Writes n pixels, each the average of an 8x8 block from the 8 rows at p, every byte of a pixel on its own.
// Rounded down, which is what the weighted average gives when all 64 weights are the same.
static inline void kvm_scale_eighth_row(const unsigned char *p, ptrdiff_t srcStride, unsigned char *out, int n, int bpp, int simd)
{
	int k = 0, j, i, c;

#if defined(KVM_SCALE_SIMD)
	if (bpp == 4 && simd)
	{
		k = kvm_scale_eighth_row4(p, srcStride, out, n);
		p += 32 * k;
		out += 4 * k;
	}
#else
	(void)simd;
#endif
	for (; k < n; k++, p += 8 * bpp, out += bpp)
	{
		for (c = 0; c < bpp; c++)
		{
			unsigned int s = 0;
			for (j = 0; j < 8; j++) { for (i = 0; i < 8; i++) { s += p[(ptrdiff_t)j * srcStride + (ptrdiff_t)i * bpp + c]; } }
			out[c] = (unsigned char)(s >> 6);
		}
	}
}

#if defined(KVM_SCALE_SIMD)
// One scaled pixel of 4 bytes from ny rows of nx source pixels. Each row is summed with the column weights and then added with its row weight.
// That is the same integer sum as weighting every pixel with both weights, so the result does not change, and every step fits 32 bits.
static inline KVM_SCALE_TARGET void kvm_scale_pixel4_simd(const unsigned char *p, ptrdiff_t srcStride, const unsigned short *wx, int nx,
	const unsigned short *wy, int ny, unsigned char *out)
{
	int j, k;
#if defined(KVM_SCALE_NEON)
	uint32x4_t sum = vdupq_n_u32(0);
	uint16x4_t h;
	uint32_t one;

	for (j = 0; j < ny; j++, p += srcStride)
	{
		uint32x4_t row = vdupq_n_u32(0);
		for (k = 0; k + 2 <= nx; k += 2)
		{
			// Two pixels widened to 16 bits, each multiplied by its own column weight
			uint16x8_t v = vmovl_u8(vld1_u8(p + 4 * k));
			row = vmlal_n_u16(row, vget_low_u16(v), wx[k]);
			row = vmlal_n_u16(row, vget_high_u16(v), wx[k + 1]);
		}
		if (k < nx)
		{
			memcpy(&one, p + 4 * k, 4);
			row = vmlal_n_u16(row, vget_low_u16(vmovl_u8(vreinterpret_u8_u32(vdup_n_u32(one)))), wx[k]);
		}
		sum = vmlaq_n_u32(sum, row, wy[j]);
	}
	h = vmovn_u32(vshrq_n_u32(sum, 24));
	one = vget_lane_u32(vreinterpret_u32_u8(vmovn_u16(vcombine_u16(h, h))), 0);
	memcpy(out, &one, 4);
#elif defined(KVM_SCALE_SSE2)
	const __m128i zero = _mm_setzero_si128();
	__m128i sum02 = zero, sum13 = zero, r;
	int one;

	for (j = 0; j < ny; j++, p += srcStride)
	{
		__m128i row = zero, wyv = _mm_set1_epi32(wy[j]), v;
		for (k = 0; k + 2 <= nx; k += 2)
		{
			// The bytes of two pixels interleaved, so _mm_madd_epi16 multiplies each by its column weight and adds the pair
			v = _mm_loadl_epi64((const __m128i *)(p + 4 * k));
			v = _mm_unpacklo_epi8(_mm_unpacklo_epi8(v, _mm_srli_si128(v, 4)), zero);
			row = _mm_add_epi32(row, _mm_madd_epi16(v, _mm_set1_epi32(wx[k] | (wx[k + 1] << 16))));
		}
		if (k < nx)
		{
			memcpy(&one, p + 4 * k, 4);
			v = _mm_unpacklo_epi16(_mm_unpacklo_epi8(_mm_cvtsi32_si128(one), zero), zero);
			row = _mm_add_epi32(row, _mm_madd_epi16(v, _mm_set1_epi32(wx[k])));
		}
		// SSE2 has no 32 bit multiply, so the even and odd bytes go through _mm_mul_epu32 on their own
		sum02 = _mm_add_epi64(sum02, _mm_mul_epu32(row, wyv));
		sum13 = _mm_add_epi64(sum13, _mm_mul_epu32(_mm_srli_epi64(row, 32), wyv));
	}
	r = _mm_or_si128(_mm_srli_epi64(sum02, 24), _mm_slli_epi64(_mm_srli_epi64(sum13, 24), 32));
	r = _mm_packus_epi16(_mm_packs_epi32(r, r), zero);
	one = _mm_cvtsi128_si32(r);
	memcpy(out, &one, 4);
#endif
}
#endif

// One scaled pixel of 4 bytes, from kvm_scale_pixel4_simd() when simd is 1 and else from plain C with the same result
static inline void kvm_scale_pixel4(const unsigned char *p, ptrdiff_t srcStride, const unsigned short *wx, int nx,
	const unsigned short *wy, int ny, unsigned char *out, int simd)
{
	int j, k;
	unsigned int s0 = 0, s1 = 0, s2 = 0, s3 = 0;

#if defined(KVM_SCALE_SIMD)
	if (simd) { kvm_scale_pixel4_simd(p, srcStride, wx, nx, wy, ny, out); return; }
#else
	(void)simd;
#endif

	for (j = 0; j < ny; j++, p += srcStride)
	{
		unsigned int r0 = 0, r1 = 0, r2 = 0, r3 = 0;
		const unsigned char *q = p;
		for (k = 0; k < nx; k++, q += 4)
		{
			r0 += (unsigned int)wx[k] * q[0]; r1 += (unsigned int)wx[k] * q[1];
			r2 += (unsigned int)wx[k] * q[2]; r3 += (unsigned int)wx[k] * q[3];
		}
		s0 += r0 * wy[j]; s1 += r1 * wy[j]; s2 += r2 * wy[j]; s3 += r3 * wy[j];
	}
	out[0] = (unsigned char)(s0 >> 24); out[1] = (unsigned char)(s1 >> 24);
	out[2] = (unsigned char)(s2 >> 24); out[3] = (unsigned char)(s3 >> 24);
}

// Writes to v the n bytes from p added over ny rows, each row times its weight from my.
// The weights of the period lists add up to at most 8, so every sum fits 16 bits.
static inline KVM_SCALE_TARGET void kvm_scale_row_sum(const unsigned char *p, ptrdiff_t srcStride, const unsigned short *my, int ny, unsigned short *v, int n)
{
	int i = 0, j;
#if defined(KVM_SCALE_NEON)
	for (; i + 16 <= n; i += 16)
	{
		uint8x16_t a = vld1q_u8(p + i);
		uint8x8_t w = vdup_n_u8((uint8_t)my[0]);
		uint16x8_t lo = vmull_u8(vget_low_u8(a), w), hi = vmull_u8(vget_high_u8(a), w);
		for (j = 1; j < ny; j++)
		{
			a = vld1q_u8(p + (ptrdiff_t)j * srcStride + i);
			w = vdup_n_u8((uint8_t)my[j]);
			lo = vmlal_u8(lo, vget_low_u8(a), w);
			hi = vmlal_u8(hi, vget_high_u8(a), w);
		}
		vst1q_u16(v + i, lo);
		vst1q_u16(v + i + 8, hi);
	}
#elif defined(KVM_SCALE_SSE2)
	const __m128i zero = _mm_setzero_si128();
	for (; i + 16 <= n; i += 16)
	{
		__m128i a = _mm_loadu_si128((const __m128i *)(p + i)), w = _mm_set1_epi16((short)my[0]);
		__m128i lo = _mm_mullo_epi16(_mm_unpacklo_epi8(a, zero), w), hi = _mm_mullo_epi16(_mm_unpackhi_epi8(a, zero), w);
		for (j = 1; j < ny; j++)
		{
			a = _mm_loadu_si128((const __m128i *)(p + (ptrdiff_t)j * srcStride + i));
			w = _mm_set1_epi16((short)my[j]);
			lo = _mm_add_epi16(lo, _mm_mullo_epi16(_mm_unpacklo_epi8(a, zero), w));
			hi = _mm_add_epi16(hi, _mm_mullo_epi16(_mm_unpackhi_epi8(a, zero), w));
		}
		_mm_storeu_si128((__m128i *)(v + i), lo);
		_mm_storeu_si128((__m128i *)(v + i + 8), hi);
	}
#endif
	for (; i < n; i++)
	{
		unsigned int s = 0;
		for (j = 0; j < ny; j++) { s += (unsigned int)my[j] * p[(ptrdiff_t)j * srcStride + i]; }
		v[i] = (unsigned short)s;
	}
}

// The scaled pixels x0 up to x1 of one row when both lists have a period. The ny source rows from rows are added with the weights my first,
// and each scaled pixel then adds its few columns of that sum, all in 16 bits. The sum is the general path's sum divided by a power of two,
// so after the shift the bytes are the same. Done in pieces of KVM_SCALE_CHUNK scaled pixels, so the row sum fits on the stack.
// Only called where kvm_scale_simd() is 1, and for 3 byte pixels, because 4 byte pixels go through kvm_scale_row2_period().
static inline KVM_SCALE_TARGET void kvm_scale_row_period(const unsigned char *rows, ptrdiff_t srcStride, unsigned char *out, int bpp,
	const kvm_scale_taps *tx, const unsigned short *my, int ny, int shift, int x0, int x1)
{
	unsigned short v[KVM_SCALE_CHUNK * 8 * 4 + 16];
	int q = tx->period, p = tx->periodSrc, taps = tx->periodTaps, xc, x, k, c;

	for (xc = x0; xc < x1; xc += KVM_SCALE_CHUNK)
	{
		int xe = (xc + KVM_SCALE_CHUNK < x1) ? xc + KVM_SCALE_CHUNK : x1;
		int sx0 = tx->start[xc], sx1 = tx->start[xe - 1] + taps, have = (sx1 < tx->src ? sx1 : tx->src) - sx0;
		int phase = xc % q, base = (xc / q) * p - sx0;

		// Rounded up to whole 16 byte steps where the source row is wide enough, so no bytes are left for the slow loop.
		// Columns past the source edge are only read with weight 0, but they must hold a number.
		int n = (have * bpp + 15) & ~15, room = (tx->src - sx0) * bpp;
		kvm_scale_row_sum(rows + (ptrdiff_t)sx0 * bpp, srcStride, my, ny, v, n < room ? n : room);
		if (have < sx1 - sx0) { memset(v + have * bpp, 0, sizeof(unsigned short) * (size_t)((sx1 - sx0 - have) * bpp)); }

		for (x = xc; x < xe; x++, out += bpp)
		{
			const unsigned short *vp = v + bpp * (base + tx->periodStart[phase]);
			for (c = 0; c < bpp; c++)
			{
				unsigned int s = 0;
				for (k = 0; k < taps; k++) { s += (unsigned int)tx->periodWeight[phase][k] * vp[bpp * k + c]; }
				out[c] = (unsigned char)(s >> shift);
			}
			if (++phase == q) { phase = 0; base += p; }
		}
	}
}

#if defined(KVM_SCALE_SIMD)
// Two rows at once for 4 byte pixels: the row sums of the two scaled rows are stored side by side for every source column,
// so the column weights are the same for every lane and the horizontal step needs one multiply per tap.
// Writes the row sums of the rows pa and pb, n bytes each, as 8 values per source pixel: the 4 bytes of pa, then the 4 bytes of pb.
static inline KVM_SCALE_TARGET void kvm_scale_row_sum2(const unsigned char *pa, const unsigned short *ma, int na, const unsigned char *pb, const unsigned short *mb, int nb,
	ptrdiff_t srcStride, unsigned short *v, int n)
{
	int i = 0, j;
#if defined(KVM_SCALE_NEON)
	for (; i + 16 <= n; i += 16)
	{
		uint8x16_t a = vld1q_u8(pa + i), b = vld1q_u8(pb + i);
		uint8x8_t w = vdup_n_u8((uint8_t)ma[0]), u = vdup_n_u8((uint8_t)mb[0]);
		uint16x8_t alo = vmull_u8(vget_low_u8(a), w), ahi = vmull_u8(vget_high_u8(a), w);
		uint16x8_t blo = vmull_u8(vget_low_u8(b), u), bhi = vmull_u8(vget_high_u8(b), u);
		for (j = 1; j < na; j++)
		{
			a = vld1q_u8(pa + (ptrdiff_t)j * srcStride + i);
			w = vdup_n_u8((uint8_t)ma[j]);
			alo = vmlal_u8(alo, vget_low_u8(a), w);
			ahi = vmlal_u8(ahi, vget_high_u8(a), w);
		}
		for (j = 1; j < nb; j++)
		{
			b = vld1q_u8(pb + (ptrdiff_t)j * srcStride + i);
			u = vdup_n_u8((uint8_t)mb[j]);
			blo = vmlal_u8(blo, vget_low_u8(b), u);
			bhi = vmlal_u8(bhi, vget_high_u8(b), u);
		}
		// The 64 bit halves are one source pixel each, so this is the transpose
		vst1q_u16(v + 2 * i, vcombine_u16(vget_low_u16(alo), vget_low_u16(blo)));
		vst1q_u16(v + 2 * i + 8, vcombine_u16(vget_high_u16(alo), vget_high_u16(blo)));
		vst1q_u16(v + 2 * i + 16, vcombine_u16(vget_low_u16(ahi), vget_low_u16(bhi)));
		vst1q_u16(v + 2 * i + 24, vcombine_u16(vget_high_u16(ahi), vget_high_u16(bhi)));
	}
#else
	const __m128i zero = _mm_setzero_si128();
	for (; i + 16 <= n; i += 16)
	{
		__m128i a = _mm_loadu_si128((const __m128i *)(pa + i)), b = _mm_loadu_si128((const __m128i *)(pb + i));
		__m128i w = _mm_set1_epi16((short)ma[0]), u = _mm_set1_epi16((short)mb[0]);
		__m128i alo = _mm_mullo_epi16(_mm_unpacklo_epi8(a, zero), w), ahi = _mm_mullo_epi16(_mm_unpackhi_epi8(a, zero), w);
		__m128i blo = _mm_mullo_epi16(_mm_unpacklo_epi8(b, zero), u), bhi = _mm_mullo_epi16(_mm_unpackhi_epi8(b, zero), u);
		for (j = 1; j < na; j++)
		{
			a = _mm_loadu_si128((const __m128i *)(pa + (ptrdiff_t)j * srcStride + i));
			w = _mm_set1_epi16((short)ma[j]);
			alo = _mm_add_epi16(alo, _mm_mullo_epi16(_mm_unpacklo_epi8(a, zero), w));
			ahi = _mm_add_epi16(ahi, _mm_mullo_epi16(_mm_unpackhi_epi8(a, zero), w));
		}
		for (j = 1; j < nb; j++)
		{
			b = _mm_loadu_si128((const __m128i *)(pb + (ptrdiff_t)j * srcStride + i));
			u = _mm_set1_epi16((short)mb[j]);
			blo = _mm_add_epi16(blo, _mm_mullo_epi16(_mm_unpacklo_epi8(b, zero), u));
			bhi = _mm_add_epi16(bhi, _mm_mullo_epi16(_mm_unpackhi_epi8(b, zero), u));
		}
		_mm_storeu_si128((__m128i *)(v + 2 * i), _mm_unpacklo_epi64(alo, blo));
		_mm_storeu_si128((__m128i *)(v + 2 * i + 8), _mm_unpackhi_epi64(alo, blo));
		_mm_storeu_si128((__m128i *)(v + 2 * i + 16), _mm_unpacklo_epi64(ahi, bhi));
		_mm_storeu_si128((__m128i *)(v + 2 * i + 24), _mm_unpackhi_epi64(ahi, bhi));
	}
#endif
	for (; i < n; i++)
	{
		unsigned int s = 0, t = 0;
		for (j = 0; j < na; j++) { s += (unsigned int)ma[j] * pa[(ptrdiff_t)j * srcStride + i]; }
		for (j = 0; j < nb; j++) { t += (unsigned int)mb[j] * pb[(ptrdiff_t)j * srcStride + i]; }
		v[(i & ~3) * 2 + (i & 3)] = (unsigned short)s;
		v[(i & ~3) * 2 + 4 + (i & 3)] = (unsigned short)t;
	}
}

// Two scaled pixels of both rows from the side by side row sums, written as two pixels to each of the rows oa and ob
static inline KVM_SCALE_TARGET void kvm_scale_quad4(const unsigned short *va, const unsigned short *vb, const unsigned short *wa, const unsigned short *wb,
	int taps, int shift, unsigned char *oa, unsigned char *ob)
{
	int k;
#if defined(KVM_SCALE_NEON)
	uint16x8_t sa = vmulq_n_u16(vld1q_u16(va), wa[0]), sb = vmulq_n_u16(vld1q_u16(vb), wb[0]);
	int16x8_t sh = vdupq_n_s16((int16_t)-shift);
	for (k = 1; k < taps; k++)
	{
		sa = vmlaq_n_u16(sa, vld1q_u16(va + 8 * k), wa[k]);
		sb = vmlaq_n_u16(sb, vld1q_u16(vb + 8 * k), wb[k]);
	}
	sa = vshlq_u16(sa, sh);
	sb = vshlq_u16(sb, sh);
	vst1_u8(oa, vmovn_u16(vcombine_u16(vget_low_u16(sa), vget_low_u16(sb))));
	vst1_u8(ob, vmovn_u16(vcombine_u16(vget_high_u16(sa), vget_high_u16(sb))));
#else
	__m128i sa = _mm_mullo_epi16(_mm_loadu_si128((const __m128i *)va), _mm_set1_epi16((short)wa[0]));
	__m128i sb = _mm_mullo_epi16(_mm_loadu_si128((const __m128i *)vb), _mm_set1_epi16((short)wb[0]));
	__m128i cnt = _mm_cvtsi32_si128(shift), r;
	for (k = 1; k < taps; k++)
	{
		sa = _mm_add_epi16(sa, _mm_mullo_epi16(_mm_loadu_si128((const __m128i *)(va + 8 * k)), _mm_set1_epi16((short)wa[k])));
		sb = _mm_add_epi16(sb, _mm_mullo_epi16(_mm_loadu_si128((const __m128i *)(vb + 8 * k)), _mm_set1_epi16((short)wb[k])));
	}
	sa = _mm_srl_epi16(sa, cnt);
	sb = _mm_srl_epi16(sb, cnt);
	r = _mm_packus_epi16(_mm_unpacklo_epi64(sa, sb), _mm_unpackhi_epi64(sa, sb));
	_mm_storel_epi64((__m128i *)oa, r);
	_mm_storel_epi64((__m128i *)ob, _mm_srli_si128(r, 8));
#endif
}

// The scaled pixels x0 up to x1 of two rows, oa from the rows pa and ob from the rows pb, 4 byte pixels, both lists with a period
static inline KVM_SCALE_TARGET void kvm_scale_row2_period(const unsigned char *pa, const unsigned short *ma, int na, const unsigned char *pb, const unsigned short *mb, int nb,
	ptrdiff_t srcStride, unsigned char *oa, unsigned char *ob, const kvm_scale_taps *tx, int shift, int x0, int x1)
{
	unsigned short v[2 * (KVM_SCALE_CHUNK * 8 * 4 + 16)];
	int q = tx->period, p = tx->periodSrc, taps = tx->periodTaps, xc, x, k, c;

	for (xc = x0; xc < x1; xc += KVM_SCALE_CHUNK)
	{
		int xe = (xc + KVM_SCALE_CHUNK < x1) ? xc + KVM_SCALE_CHUNK : x1;
		int sx0 = tx->start[xc], sx1 = tx->start[xe - 1] + taps, have = (sx1 < tx->src ? sx1 : tx->src) - sx0;
		int phase = xc % q, base = (xc / q) * p - sx0;
		int n = (have * 4 + 15) & ~15, room = (tx->src - sx0) * 4;

		kvm_scale_row_sum2(pa + (ptrdiff_t)sx0 * 4, ma, na, pb + (ptrdiff_t)sx0 * 4, mb, nb, srcStride, v, n < room ? n : room);
		if (have < sx1 - sx0) { memset(v + have * 8, 0, sizeof(unsigned short) * (size_t)((sx1 - sx0 - have) * 8)); }

		for (x = xc; x + 2 <= xe; x += 2, oa += 8, ob += 8)
		{
			int phaseB = (phase + 1 == q) ? 0 : phase + 1, baseB = (phaseB == 0) ? base + p : base;
			const unsigned short *va = v + 8 * (base + tx->periodStart[phase]), *vb = v + 8 * (baseB + tx->periodStart[phaseB]);
			switch (taps)
			{
			case 2: kvm_scale_quad4(va, vb, tx->periodWeight[phase], tx->periodWeight[phaseB], 2, shift, oa, ob); break;
			case 4: kvm_scale_quad4(va, vb, tx->periodWeight[phase], tx->periodWeight[phaseB], 4, shift, oa, ob); break;
			default: kvm_scale_quad4(va, vb, tx->periodWeight[phase], tx->periodWeight[phaseB], taps, shift, oa, ob); break;
			}
			phase = (phaseB + 1 == q) ? 0 : phaseB + 1;
			base = (phase == 0) ? baseB + p : baseB;
		}
		for (; x < xe; x++, oa += 4, ob += 4)
		{
			const unsigned short *vp = v + 8 * (base + tx->periodStart[phase]);
			for (c = 0; c < 4; c++)
			{
				unsigned int s = 0, t = 0;
				for (k = 0; k < taps; k++) { s += (unsigned int)tx->periodWeight[phase][k] * vp[8 * k + c]; t += (unsigned int)tx->periodWeight[phase][k] * vp[8 * k + 4 + c]; }
				oa[c] = (unsigned char)(s >> shift);
				ob[c] = (unsigned char)(t >> shift);
			}
			if (++phase == q) { phase = 0; base += p; }
		}
	}
}

// Fixed paths for 4 byte pixels at four of the viewer's steps, where a group of source pixels always gives the same few scaled pixels:
// 75% makes 3 of 4, 87.5% makes 7 of 8, 62.5% makes 5 of 8, and 37.5% makes 3 of 8. Each path is checked against the lists, and its weights come from them.
// The weights of one direction add up to 4 or 8, so every sum fits 16 bits, and the bytes are the same as the general path's.
#if defined(_MSC_VER)
#define KVM_SCALE_FORCEINLINE __forceinline
#else
#define KVM_SCALE_FORCEINLINE inline __attribute__((always_inline))
#endif

// The few vector steps the fixed paths are made of, the same for SSE2 and NEON. A vector holds 8 values of 16 bits, which is 2 pixels.
#if defined(KVM_SCALE_NEON)
typedef uint16x8_t kvm_scale_v16;
typedef uint8x8_t kvm_scale_vrow;
static KVM_SCALE_FORCEINLINE KVM_SCALE_TARGET kvm_scale_vrow kvm_scale_v_rowweight(unsigned short w) { return vdup_n_u8((uint8_t)w); }
static KVM_SCALE_FORCEINLINE KVM_SCALE_TARGET kvm_scale_v16 kvm_scale_v_pair(unsigned short a, unsigned short b) { return vcombine_u16(vdup_n_u16(a), vdup_n_u16(b)); }
static KVM_SCALE_FORCEINLINE KVM_SCALE_TARGET kvm_scale_v16 kvm_scale_v_mul(kvm_scale_v16 a, kvm_scale_v16 w) { return vmulq_u16(a, w); }
static KVM_SCALE_FORCEINLINE KVM_SCALE_TARGET kvm_scale_v16 kvm_scale_v_mla(kvm_scale_v16 s, kvm_scale_v16 a, kvm_scale_v16 w) { return vmlaq_u16(s, a, w); }
// The second pixel of a and the first of b
static KVM_SCALE_FORCEINLINE KVM_SCALE_TARGET kvm_scale_v16 kvm_scale_v_ext(kvm_scale_v16 a, kvm_scale_v16 b) { return vextq_u16(a, b, 4); }
// The first pixels of a and b
static KVM_SCALE_FORCEINLINE KVM_SCALE_TARGET kvm_scale_v16 kvm_scale_v_lo(kvm_scale_v16 a, kvm_scale_v16 b) { return vcombine_u16(vget_low_u16(a), vget_low_u16(b)); }
// The second pixels of a and b
static KVM_SCALE_FORCEINLINE KVM_SCALE_TARGET kvm_scale_v16 kvm_scale_v_hi(kvm_scale_v16 a, kvm_scale_v16 b) { return vcombine_u16(vget_high_u16(a), vget_high_u16(b)); }
// Adds a fourth row to what kvm_scale_v_rows() made
static KVM_SCALE_FORCEINLINE KVM_SCALE_TARGET void kvm_scale_v_row_add(const unsigned char *p, kvm_scale_vrow y, kvm_scale_v16 *lo, kvm_scale_v16 *hi)
{
	uint8x16_t a = vld1q_u8(p);
	*lo = vmlal_u8(*lo, vget_low_u8(a), y);
	*hi = vmlal_u8(*hi, vget_high_u8(a), y);
}

// The 16 bytes at pa, pb and pc, 4 pixels of three rows, added with the row weights: pixels 0 and 1 in lo, 2 and 3 in hi. pc is left out when three is 0.
static KVM_SCALE_FORCEINLINE KVM_SCALE_TARGET void kvm_scale_v_rows(const unsigned char *pa, const unsigned char *pb, const unsigned char *pc, int three,
	kvm_scale_vrow ya, kvm_scale_vrow yb, kvm_scale_vrow yc, kvm_scale_v16 *lo, kvm_scale_v16 *hi)
{
	uint8x16_t a = vld1q_u8(pa), b = vld1q_u8(pb);
	*lo = vmlal_u8(vmull_u8(vget_low_u8(a), ya), vget_low_u8(b), yb);
	*hi = vmlal_u8(vmull_u8(vget_high_u8(a), ya), vget_high_u8(b), yb);
	if (three)
	{
		uint8x16_t c = vld1q_u8(pc);
		*lo = vmlal_u8(*lo, vget_low_u8(c), yc);
		*hi = vmlal_u8(*hi, vget_high_u8(c), yc);
	}
}

// Writes the 2 pixels of v, or only the first one when n is 1, after the shift, which is 4 or 6
static KVM_SCALE_FORCEINLINE KVM_SCALE_TARGET void kvm_scale_v_store(unsigned char *out, kvm_scale_v16 v, int shift, int n)
{
	uint8x8_t b = (shift == 4) ? vshrn_n_u16(v, 4) : vshrn_n_u16(v, 6);
	uint32_t first;
	if (n == 2) { vst1_u8(out, b); return; }
	first = vget_lane_u32(vreinterpret_u32_u8(b), 0);
	memcpy(out, &first, 4);
}
#else
typedef __m128i kvm_scale_v16;
typedef __m128i kvm_scale_vrow;
static KVM_SCALE_FORCEINLINE KVM_SCALE_TARGET kvm_scale_vrow kvm_scale_v_rowweight(unsigned short w) { return _mm_set1_epi16((short)w); }
static KVM_SCALE_FORCEINLINE KVM_SCALE_TARGET kvm_scale_v16 kvm_scale_v_pair(unsigned short a, unsigned short b) { return _mm_unpacklo_epi64(_mm_set1_epi16((short)a), _mm_set1_epi16((short)b)); }
static KVM_SCALE_FORCEINLINE KVM_SCALE_TARGET kvm_scale_v16 kvm_scale_v_mul(kvm_scale_v16 a, kvm_scale_v16 w) { return _mm_mullo_epi16(a, w); }
static KVM_SCALE_FORCEINLINE KVM_SCALE_TARGET kvm_scale_v16 kvm_scale_v_mla(kvm_scale_v16 s, kvm_scale_v16 a, kvm_scale_v16 w) { return _mm_add_epi16(s, _mm_mullo_epi16(a, w)); }
static KVM_SCALE_FORCEINLINE KVM_SCALE_TARGET kvm_scale_v16 kvm_scale_v_ext(kvm_scale_v16 a, kvm_scale_v16 b) { return _mm_unpacklo_epi64(_mm_srli_si128(a, 8), b); }
static KVM_SCALE_FORCEINLINE KVM_SCALE_TARGET kvm_scale_v16 kvm_scale_v_lo(kvm_scale_v16 a, kvm_scale_v16 b) { return _mm_unpacklo_epi64(a, b); }
static KVM_SCALE_FORCEINLINE KVM_SCALE_TARGET kvm_scale_v16 kvm_scale_v_hi(kvm_scale_v16 a, kvm_scale_v16 b) { return _mm_unpackhi_epi64(a, b); }
static KVM_SCALE_FORCEINLINE KVM_SCALE_TARGET void kvm_scale_v_row_add(const unsigned char *p, kvm_scale_vrow y, kvm_scale_v16 *lo, kvm_scale_v16 *hi)
{
	const __m128i zero = _mm_setzero_si128();
	__m128i a = _mm_loadu_si128((const __m128i *)p);
	*lo = _mm_add_epi16(*lo, _mm_mullo_epi16(_mm_unpacklo_epi8(a, zero), y));
	*hi = _mm_add_epi16(*hi, _mm_mullo_epi16(_mm_unpackhi_epi8(a, zero), y));
}

static KVM_SCALE_FORCEINLINE KVM_SCALE_TARGET void kvm_scale_v_rows(const unsigned char *pa, const unsigned char *pb, const unsigned char *pc, int three,
	kvm_scale_vrow ya, kvm_scale_vrow yb, kvm_scale_vrow yc, kvm_scale_v16 *lo, kvm_scale_v16 *hi)
{
	const __m128i zero = _mm_setzero_si128();
	__m128i a = _mm_loadu_si128((const __m128i *)pa), b = _mm_loadu_si128((const __m128i *)pb);
	*lo = _mm_add_epi16(_mm_mullo_epi16(_mm_unpacklo_epi8(a, zero), ya), _mm_mullo_epi16(_mm_unpacklo_epi8(b, zero), yb));
	*hi = _mm_add_epi16(_mm_mullo_epi16(_mm_unpackhi_epi8(a, zero), ya), _mm_mullo_epi16(_mm_unpackhi_epi8(b, zero), yb));
	if (three)
	{
		__m128i c = _mm_loadu_si128((const __m128i *)pc);
		*lo = _mm_add_epi16(*lo, _mm_mullo_epi16(_mm_unpacklo_epi8(c, zero), yc));
		*hi = _mm_add_epi16(*hi, _mm_mullo_epi16(_mm_unpackhi_epi8(c, zero), yc));
	}
}

static KVM_SCALE_FORCEINLINE KVM_SCALE_TARGET void kvm_scale_v_store(unsigned char *out, kvm_scale_v16 v, int shift, int n)
{
	__m128i b = (shift == 4) ? _mm_srli_epi16(v, 4) : _mm_srli_epi16(v, 6);
	int first;
	b = _mm_packus_epi16(b, b);
	if (n == 2) { _mm_storel_epi64((__m128i *)out, b); return; }
	first = _mm_cvtsi128_si32(b);
	memcpy(out, &first, 4);
}
#endif

// One group of the fixed path kind: the source pixels at pa, pb and pc (one row each) give the scaled pixels written to out.
// w holds the column weights for every pair of scaled pixels, made by kvm_scale_rect_fixed().
static KVM_SCALE_FORCEINLINE KVM_SCALE_TARGET void kvm_scale_group(int kind, const unsigned char *pa, const unsigned char *pb, const unsigned char *pc, const unsigned char *pd, int four,
	kvm_scale_vrow ya, kvm_scale_vrow yb, kvm_scale_vrow yc, kvm_scale_vrow yd, const kvm_scale_v16 *w, int shift, unsigned char *out)
{
	kvm_scale_v16 r0, r1, r2, r3, s;
	int three = (kind == KVM_SCALE_FIXED_8TO5 || kind == KVM_SCALE_FIXED_8TO3);

	kvm_scale_v_rows(pa, pb, pc, three, ya, yb, yc, &r0, &r1);
	if (four) { kvm_scale_v_row_add(pd, yd, &r0, &r1); }
	if (kind == KVM_SCALE_FIXED_4TO3)
	{
		// Scaled pixel 0, 1 and 2 show the source pixels 0 and 1, 1 and 2, and 2 and 3
		kvm_scale_v_store(out, kvm_scale_v_mla(kvm_scale_v_mul(r0, w[0]), kvm_scale_v_ext(r0, r1), w[1]), shift, 2);
		kvm_scale_v_store(out + 8, kvm_scale_v_mla(kvm_scale_v_mul(r1, w[2]), kvm_scale_v_ext(r1, r1), w[3]), shift, 1);
		return;
	}
	kvm_scale_v_rows(pa + 16, pb + 16, pc + 16, three, ya, yb, yc, &r2, &r3);
	if (four) { kvm_scale_v_row_add(pd + 16, yd, &r2, &r3); }
	if (kind == KVM_SCALE_FIXED_8TO3)
	{
		// 37.5%: scaled pixel 0 and 1 side by side, from the source pixel pairs 0 and 2, 1 and 3, 2 and 4, and 3 and 5, where 3 has weight 0 for pixel 0
		s = kvm_scale_v_mla(kvm_scale_v_mul(kvm_scale_v_lo(r0, r1), w[0]), kvm_scale_v_hi(r0, r1), w[1]);
		s = kvm_scale_v_mla(kvm_scale_v_mla(s, kvm_scale_v_lo(r1, r2), w[2]), kvm_scale_v_hi(r1, r2), w[3]);
		kvm_scale_v_store(out, s, shift, 2);
		// Scaled pixel 2 from the source pixels 5, 6 and 7 in the low half
		s = kvm_scale_v_mla(kvm_scale_v_mla(kvm_scale_v_mul(kvm_scale_v_ext(r2, r3), w[4]), r3, w[5]), kvm_scale_v_ext(r3, r3), w[6]);
		kvm_scale_v_store(out + 8, s, shift, 1);
		return;
	}
	if (kind == KVM_SCALE_FIXED_8TO7)
	{
		// Scaled pixel k shows the source pixels k and k + 1
		kvm_scale_v_store(out, kvm_scale_v_mla(kvm_scale_v_mul(r0, w[0]), kvm_scale_v_ext(r0, r1), w[1]), shift, 2);
		kvm_scale_v_store(out + 8, kvm_scale_v_mla(kvm_scale_v_mul(r1, w[2]), kvm_scale_v_ext(r1, r2), w[3]), shift, 2);
		kvm_scale_v_store(out + 16, kvm_scale_v_mla(kvm_scale_v_mul(r2, w[4]), kvm_scale_v_ext(r2, r3), w[5]), shift, 2);
		kvm_scale_v_store(out + 24, kvm_scale_v_mla(kvm_scale_v_mul(r3, w[6]), kvm_scale_v_ext(r3, r3), w[7]), shift, 1);
		return;
	}
	// 62.5%: scaled pixel 0 to 4 show the source pixels 0 to 1, 1 to 3, 3 to 4, 4 to 6 and 6 to 7. A third weight of 0 fills the pixels with two.
	kvm_scale_v_store(out, kvm_scale_v_mla(kvm_scale_v_mla(kvm_scale_v_mul(r0, w[0]), kvm_scale_v_ext(r0, r1), w[1]), r1, w[2]), shift, 2);
	kvm_scale_v_store(out + 8, kvm_scale_v_mla(kvm_scale_v_mla(kvm_scale_v_mul(kvm_scale_v_ext(r1, r2), w[3]), r2, w[4]), kvm_scale_v_ext(r2, r3), w[5]), shift, 2);
	kvm_scale_v_store(out + 16, kvm_scale_v_mla(kvm_scale_v_mul(r3, w[6]), kvm_scale_v_ext(r3, r3), w[7]), shift, 1);
}

// The scaled pixels x0 up to x1 of the rows y0 up to y1 with the fixed path kind, which fits both lists.
// A group that x0 or x1 cuts through is made whole and the pixels inside are copied.
// The last group of the picture can have fewer source pixels than a whole group, so those go to a buffer of a whole group first.
static KVM_SCALE_FORCEINLINE KVM_SCALE_TARGET void kvm_scale_rect_fixed_kind(int kind, const unsigned char *src, ptrdiff_t srcStride, unsigned char *dst, ptrdiff_t dstStride,
	const kvm_scale_taps *tx, const kvm_scale_taps *ty, int x0, int y0, int x1, int y1)
{
	const unsigned short (*pw)[8] = tx->periodWeight;
	// Constants for each kind, so the compiler makes every path with fixed sizes and shifts. 75% divides by 4 twice, the others by 8.
	int q = (kind == KVM_SCALE_FIXED_4TO3 || kind == KVM_SCALE_FIXED_8TO3) ? 3 : (kind == KVM_SCALE_FIXED_8TO7 ? 7 : 5), groupBytes = (kind == KVM_SCALE_FIXED_4TO3) ? 16 : 32;
	int shift = (kind == KVM_SCALE_FIXED_4TO3) ? 4 : 6, x, y, k;
	unsigned char tmp[32], edge[128] = { 0 };
	int groupSrc = groupBytes / 4, left;
	kvm_scale_v16 w[8];

	if (kind == KVM_SCALE_FIXED_4TO3 || kind == KVM_SCALE_FIXED_8TO7)
	{
		// The pair k holds the scaled pixels 2k and 2k + 1, with the weights of their left source pixel in w[2k] and of the right one in w[2k + 1]
		for (k = 0; k < q; k += 2)
		{
			w[k] = kvm_scale_v_pair(pw[k][0], k + 1 < q ? pw[k + 1][0] : 0);
			w[k + 1] = kvm_scale_v_pair(pw[k][1], k + 1 < q ? pw[k + 1][1] : 0);
		}
	}
	else if (kind == KVM_SCALE_FIXED_8TO3)
	{
		w[0] = kvm_scale_v_pair(pw[0][0], pw[1][0]);
		w[1] = kvm_scale_v_pair(pw[0][1], pw[1][1]);
		w[2] = kvm_scale_v_pair(pw[0][2], pw[1][2]);
		w[3] = kvm_scale_v_pair(0, pw[1][3]);
		w[4] = kvm_scale_v_pair(pw[2][0], 0);
		w[5] = kvm_scale_v_pair(pw[2][1], 0);
		w[6] = kvm_scale_v_pair(pw[2][2], 0);
	}
	else
	{
		w[0] = kvm_scale_v_pair(pw[0][0], pw[1][0]);
		w[1] = kvm_scale_v_pair(pw[0][1], pw[1][1]);
		w[2] = kvm_scale_v_pair(0, pw[1][2]);
		w[3] = kvm_scale_v_pair(pw[2][0], pw[3][0]);
		w[4] = kvm_scale_v_pair(pw[2][1], pw[3][1]);
		w[5] = kvm_scale_v_pair(0, pw[3][2]);
		w[6] = kvm_scale_v_pair(pw[4][0], 0);
		w[7] = kvm_scale_v_pair(pw[4][1], 0);
	}

	for (y = y0; y < y1; y++)
	{
		const unsigned short *wy = ty->periodWeight[y % ty->period];
		const unsigned char *pa = src + (ptrdiff_t)ty->start[y] * srcStride + (ptrdiff_t)(x0 / q) * groupBytes, *pb = pa + srcStride;
		// A row with two source rows gets its second row again with weight 0, so nothing past the picture is read
		const unsigned char *pc = (ty->count[y] > 2) ? pb + srcStride : pb;
		unsigned char *out = dst + (ptrdiff_t)y * dstStride + (ptrdiff_t)x0 * 4;
		// Only 37.5% has scaled rows with four source rows
		const unsigned char *pd = (ty->count[y] > 3) ? pc + srcStride : pc;
		int four = (kind == KVM_SCALE_FIXED_8TO3 && ty->count[y] > 3);
		kvm_scale_vrow ya = kvm_scale_v_rowweight(wy[0]), yb = kvm_scale_v_rowweight(wy[1]), yc = kvm_scale_v_rowweight(ty->count[y] > 2 ? wy[2] : 0), yd = kvm_scale_v_rowweight(four ? wy[3] : 0);

		x = x0;
		if (x % q != 0)
		{
			// A group that x0 cuts through is made from a copy that starts at the first source pixel x0 shows.
			// The pixels left of it only go into scaled pixels that are not written, and a caller's picture can start at x0.
			int skip = (tx->start[x] - (x / q) * groupSrc) * 4;
			left = (tx->src - (x / q) * groupSrc) * 4;
			if (left > groupBytes) { left = groupBytes; }
			memcpy(edge + skip, pa + skip, (size_t)(left - skip)); memcpy(edge + 32 + skip, pb + skip, (size_t)(left - skip));
			memcpy(edge + 64 + skip, pc + skip, (size_t)(left - skip)); memcpy(edge + 96 + skip, pd + skip, (size_t)(left - skip));
			kvm_scale_group(kind, edge, edge + 32, edge + 64, edge + 96, four, ya, yb, yc, yd, w, shift, tmp);
			for (k = x % q; k < q && x < x1; k++, x++, out += 4) { memcpy(out, tmp + 4 * k, 4); }
			pa += groupBytes; pb += groupBytes; pc += groupBytes; pd += groupBytes;
		}
		for (; x + q <= x1; x += q, pa += groupBytes, pb += groupBytes, pc += groupBytes, pd += groupBytes, out += 4 * q) { kvm_scale_group(kind, pa, pb, pc, pd, four, ya, yb, yc, yd, w, shift, out); }
		if (x < x1)
		{
			left = (tx->src - (x / q) * groupSrc) * 4;
			if (left < groupBytes)
			{
				memcpy(edge, pa, (size_t)left); memcpy(edge + 32, pb, (size_t)left); memcpy(edge + 64, pc, (size_t)left); memcpy(edge + 96, pd, (size_t)left);
				pa = edge; pb = edge + 32; pc = edge + 64; pd = edge + 96;
			}
			kvm_scale_group(kind, pa, pb, pc, pd, four, ya, yb, yc, yd, w, shift, tmp);
			for (k = 0; x < x1; k++, x++, out += 4) { memcpy(out, tmp + 4 * k, 4); }
		}
	}
}

// Called with kind as a constant in each case, so every path is compiled for its own group
static inline KVM_SCALE_TARGET void kvm_scale_rect_fixed(int kind, const unsigned char *src, ptrdiff_t srcStride, unsigned char *dst, ptrdiff_t dstStride,
	const kvm_scale_taps *tx, const kvm_scale_taps *ty, int x0, int y0, int x1, int y1)
{
	switch (kind)
	{
	case KVM_SCALE_FIXED_4TO3: kvm_scale_rect_fixed_kind(KVM_SCALE_FIXED_4TO3, src, srcStride, dst, dstStride, tx, ty, x0, y0, x1, y1); break;
	case KVM_SCALE_FIXED_8TO7: kvm_scale_rect_fixed_kind(KVM_SCALE_FIXED_8TO7, src, srcStride, dst, dstStride, tx, ty, x0, y0, x1, y1); break;
	case KVM_SCALE_FIXED_8TO3: kvm_scale_rect_fixed_kind(KVM_SCALE_FIXED_8TO3, src, srcStride, dst, dstStride, tx, ty, x0, y0, x1, y1); break;
	default: kvm_scale_rect_fixed_kind(KVM_SCALE_FIXED_8TO5, src, srcStride, dst, dstStride, tx, ty, x0, y0, x1, y1); break;
	}
}
#endif

// Writes the scaled pixels x0 up to x1 of the rows y0 up to y1. Each one is the weighted average of the source pixels it shows, rounded down.
// bpp is 3 or 4 bytes per pixel, the same in src and dst, and every byte of a pixel is averaged. A stride can be negative.
static inline void kvm_scale_rect(const unsigned char *src, ptrdiff_t srcStride, unsigned char *dst, ptrdiff_t dstStride, int bpp,
	const kvm_scale_taps *tx, const kvm_scale_taps *ty, int x0, int y0, int x1, int y1)
{
	int x, y, j, k, c;
	// At exactly half size every scaled pixel shows a whole 2x2 block, and all four weights are the same
	int half = (tx->src == 2 * tx->dst && ty->src == 2 * ty->dst);
	int simd = kvm_scale_simd();
	// At exactly an eighth every scaled pixel shows a whole 8x8 block, and all 64 weights are the same. Only the 4 byte SIMD code is faster than the lists
	int eighth = (simd && bpp == 4 && tx->period == 1 && tx->periodSrc == 8 && ty->period == 1 && ty->periodSrc == 8);
	// Without SIMD the period path is slower than the general one, so it is only used with SSE2 or NEON
	int period = (simd && tx->period != 0 && ty->period != 0);

	if (half)
	{
		for (y = y0; y < y1 && x0 < x1; y++)
		{
			const unsigned char *p = src + (ptrdiff_t)ty->start[y] * srcStride + (ptrdiff_t)tx->start[x0] * bpp;
			kvm_scale_half_row(p, p + srcStride, dst + (ptrdiff_t)y * dstStride + (ptrdiff_t)x0 * bpp, x1 - x0, bpp, simd);
		}
		return;
	}
	if (eighth)
	{
		for (y = y0; y < y1 && x0 < x1; y++)
		{
			const unsigned char *p = src + (ptrdiff_t)ty->start[y] * srcStride + (ptrdiff_t)tx->start[x0] * bpp;
			kvm_scale_eighth_row(p, srcStride, dst + (ptrdiff_t)y * dstStride + (ptrdiff_t)x0 * bpp, x1 - x0, bpp, simd);
		}
		return;
	}
#if defined(KVM_SCALE_SIMD)
	// 87.5%, 75%, 62.5% and 37.5% have paths of their own for 4 byte pixels
	if (period && bpp == 4 && tx->fixed != 0 && tx->fixed == ty->fixed) { kvm_scale_rect_fixed(tx->fixed, src, srcStride, dst, dstStride, tx, ty, x0, y0, x1, y1); return; }
#endif

	for (y = y0; y < y1; y++)
	{
		const unsigned short *wy = ty->weight + (size_t)y * (size_t)ty->max;
		const unsigned char *rows = src + (ptrdiff_t)ty->start[y] * srcStride;
		unsigned char *out = dst + (ptrdiff_t)y * dstStride + (ptrdiff_t)x0 * bpp;
#if defined(KVM_SCALE_SIMD)
		// Two rows at a time, so the column weights are the same for every lane. A last row on its own is made twice.
		if (period && bpp == 4)
		{
			int yb = (y + 1 < y1) ? y + 1 : y;
			kvm_scale_row2_period(rows, ty->periodWeight[y % ty->period], ty->count[y], src + (ptrdiff_t)ty->start[yb] * srcStride, ty->periodWeight[yb % ty->period], ty->count[yb], srcStride,
				out, out + (ptrdiff_t)(yb - y) * dstStride, tx, tx->periodShift + ty->periodShift, x0, x1);
			y = yb;
			continue;
		}
#endif
		if (period)
		{
			kvm_scale_row_period(rows, srcStride, out, bpp, tx, ty->periodWeight[y % ty->period], ty->count[y], tx->periodShift + ty->periodShift, x0, x1);
			continue;
		}
		for (x = x0; x < x1; x++, out += bpp)
		{
			const unsigned short *wx = tx->weight + (size_t)x * (size_t)tx->max;
			// The weights of a pixel add up to KVM_SCALE_ONE squared, 2^24, so a sum of 8 bit values fits 32 bits
			unsigned int sum[4] = { 0, 0, 0, 0 };
			if (bpp == 4)
			{
				kvm_scale_pixel4(rows + (ptrdiff_t)tx->start[x] * 4, srcStride, wx, tx->count[x], wy, ty->count[y], out, simd);
				continue;
			}
			for (j = 0; j < ty->count[y]; j++)
			{
				const unsigned char *p = rows + (ptrdiff_t)j * srcStride + (ptrdiff_t)tx->start[x] * bpp;
				for (k = 0; k < tx->count[x]; k++, p += bpp)
				{
					unsigned int w = (unsigned int)wx[k] * wy[j];
					for (c = 0; c < bpp; c++) { sum[c] += w * p[c]; }
				}
			}
			for (c = 0; c < bpp; c++) { out[c] = (unsigned char)(sum[c] >> 24); }
		}
	}
}

#endif
