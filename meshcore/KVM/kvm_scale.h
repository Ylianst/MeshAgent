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

// Scaling of a captured picture to the size a viewer asked for. Plain C without platform calls or state of its own,
// so the capture code of every platform can include it. All functions are static inline.

#include <stdlib.h>
#include <string.h>
#include <stddef.h>

// SSE2 or NEON for 4 byte pixels, where the compiler has them
#if defined(_M_X64) || defined(__x86_64__) || defined(__SSE2__) || (defined(_M_IX86_FP) && _M_IX86_FP >= 2)
#include <emmintrin.h>
#define KVM_SCALE_SSE2
#elif defined(_M_ARM64)
#include <arm64_neon.h>
#define KVM_SCALE_NEON
#elif defined(__aarch64__)
#include <arm_neon.h>
#define KVM_SCALE_NEON
#endif

// The source pixels one scaled column or row shows: count of them from start, each with the part of it that lies inside the scaled pixel.
// The parts are weights that add up to KVM_SCALE_ONE, with max entries for every column or row.
typedef struct kvm_scale_taps
{
	int *start;
	int *count;
	unsigned short *weight;
	int max;
	int src;	// The sizes the lists were made for
	int dst;
	// When src / dst is P / Q in lowest terms with P 2, 4 or 8, every weight is a whole multiple of KVM_SCALE_ONE / P.
	// The lists then repeat every Q scaled pixels with P more source pixels, and these hold the first Q with the weights divided by KVM_SCALE_ONE / P.
	// period is Q, or 0 when the lists do not repeat that way. Each weight is there four times, so SIMD code loads it for all bytes of a pixel.
	int period;
	int periodSrc;
	int periodTaps;
	int periodShift;
	int periodStart[8];
	unsigned short periodWeight[8][8][4];
} kvm_scale_taps;
#define KVM_SCALE_ONE 4096
#define KVM_SCALE_CHUNK 32

static inline void kvm_scale_taps_free(kvm_scale_taps *t)
{
	free(t->start);
	free(t->count);
	free(t->weight);
	memset(t, 0, sizeof(*t));
}

// Sets the period fields of t from its lists, or period to 0 when the ratio is not P / Q with P 2, 4 or 8.
// Every entry is checked against the first period, so the fast path never shows anything the lists would not.
static inline void kvm_scale_taps_period(kvm_scale_taps *t)
{
	int a = t->src, b = t->dst, r, p, q, d, k, unit, taps = 0, shift;

	t->period = 0;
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
			if (d < q) { t->periodWeight[d][k][0] = t->periodWeight[d][k][1] = t->periodWeight[d][k][2] = t->periodWeight[d][k][3] = (unsigned short)(w[k] / unit); }
			else if (w[k] / unit != t->periodWeight[phase][k][0]) { return; }
		}
	}
	t->periodSrc = p;
	t->periodTaps = taps;
	t->periodShift = shift;
	t->period = q;
}

// Fills t for src source pixels shown by dst scaled pixels, and returns 1 when the lists could not be allocated
static inline int kvm_scale_taps_build(kvm_scale_taps *t, int src, int dst)
{
	int d, k;

	if (t->start != NULL && t->src == src && t->dst == dst) { return 0; }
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
	t->src = src;
	t->dst = dst;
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
	*d0 = (int)((long long)s0 * t->dst / t->src);
	*d1 = (int)(((long long)s1 * t->dst + t->src - 1) / t->src);
	if (*d1 > t->dst) { *d1 = t->dst; }
}

// Writes n pixels, each the average of a 2x2 block from the rows p and q, every byte of a pixel on its own.
// Rounded down, which is what the weighted average gives when all four weights are the same.
static inline void kvm_scale_half_row(const unsigned char *p, const unsigned char *q, unsigned char *out, int n, int bpp)
{
	int k = 0, c;

	if (bpp == 4)
	{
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
	}
	for (; k < n; k++, p += 2 * bpp, q += 2 * bpp, out += bpp)
	{
		for (c = 0; c < bpp; c++) { out[c] = (unsigned char)((p[c] + p[c + bpp] + q[c] + q[c + bpp]) >> 2); }
	}
}

// One scaled pixel of 4 bytes from ny rows of nx source pixels. Each row is summed with the column weights and then added with its row weight.
// That is the same integer sum as weighting every pixel with both weights, so the result does not change, and every step fits 32 bits.
static inline void kvm_scale_pixel4(const unsigned char *p, ptrdiff_t srcStride, const unsigned short *wx, int nx,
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
#else
	unsigned int s0 = 0, s1 = 0, s2 = 0, s3 = 0;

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
#endif
}

// Writes to v the n bytes from p added over ny rows, each row times its weight from my.
// The weights of the period lists add up to at most 8, so every sum fits 16 bits.
static inline void kvm_scale_row_sum(const unsigned char *p, ptrdiff_t srcStride, const unsigned short *my, int ny, unsigned short *v, int n)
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

#if defined(KVM_SCALE_NEON) || defined(KVM_SCALE_SSE2)
// Two scaled pixels of 4 bytes from the row sum, the first from va with the weights wa and the second from vb with wb.
// Called with taps as a constant where it can be, so the compiler unrolls the loop.
static inline void kvm_scale_pair4(const unsigned short *va, const unsigned short *vb, const unsigned short (*wa)[4], const unsigned short (*wb)[4],
	int taps, int shift, unsigned char *out)
{
	int k;
#if defined(KVM_SCALE_NEON)
	uint16x8_t sum = vmulq_u16(vcombine_u16(vld1_u16(va), vld1_u16(vb)), vcombine_u16(vld1_u16(wa[0]), vld1_u16(wb[0])));
	for (k = 1; k < taps; k++)
	{
		sum = vmlaq_u16(sum, vcombine_u16(vld1_u16(va + 4 * k), vld1_u16(vb + 4 * k)), vcombine_u16(vld1_u16(wa[k]), vld1_u16(wb[k])));
	}
	vst1_u8(out, vmovn_u16(vshlq_u16(sum, vdupq_n_s16((int16_t)-shift))));
#else
	__m128i sum = _mm_setzero_si128();
	for (k = 0; k < taps; k++)
	{
		__m128i pv = _mm_unpacklo_epi64(_mm_loadl_epi64((const __m128i *)(va + 4 * k)), _mm_loadl_epi64((const __m128i *)(vb + 4 * k)));
		__m128i wv = _mm_unpacklo_epi64(_mm_loadl_epi64((const __m128i *)wa[k]), _mm_loadl_epi64((const __m128i *)wb[k]));
		sum = _mm_add_epi16(sum, _mm_mullo_epi16(pv, wv));
	}
	sum = _mm_srl_epi16(sum, _mm_cvtsi32_si128(shift));
	_mm_storel_epi64((__m128i *)out, _mm_packus_epi16(sum, sum));
#endif
}
#endif

// The scaled pixels x0 up to x1 of one row when both lists have a period. The ny source rows from rows are added with the weights my first,
// and each scaled pixel then adds its few columns of that sum, all in 16 bits. The sum is the general path's sum divided by a power of two,
// so after the shift the bytes are the same. Done in pieces of KVM_SCALE_CHUNK scaled pixels, so the row sum fits on the stack.
static inline void kvm_scale_row_period(const unsigned char *rows, ptrdiff_t srcStride, unsigned char *out, int bpp,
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

		x = xc;
#if defined(KVM_SCALE_NEON) || defined(KVM_SCALE_SSE2)
		if (bpp == 4)
		{
			for (; x + 2 <= xe; x += 2, out += 8)
			{
				// Two scaled pixels at once, each with its own weights
				int phaseB = (phase + 1 == q) ? 0 : phase + 1, baseB = (phaseB == 0) ? base + p : base;
				const unsigned short *va = v + 4 * (base + tx->periodStart[phase]), *vb = v + 4 * (baseB + tx->periodStart[phaseB]);
				switch (taps)
				{
				case 2: kvm_scale_pair4(va, vb, tx->periodWeight[phase], tx->periodWeight[phaseB], 2, shift, out); break;
				case 3: kvm_scale_pair4(va, vb, tx->periodWeight[phase], tx->periodWeight[phaseB], 3, shift, out); break;
				case 4: kvm_scale_pair4(va, vb, tx->periodWeight[phase], tx->periodWeight[phaseB], 4, shift, out); break;
				default: kvm_scale_pair4(va, vb, tx->periodWeight[phase], tx->periodWeight[phaseB], taps, shift, out); break;
				}
				phase = (phaseB + 1 == q) ? 0 : phaseB + 1;
				base = (phase == 0) ? baseB + p : baseB;
			}
		}
#endif
		for (; x < xe; x++, out += bpp)
		{
			const unsigned short *vp = v + bpp * (base + tx->periodStart[phase]);
			for (c = 0; c < bpp; c++)
			{
				unsigned int s = 0;
				for (k = 0; k < taps; k++) { s += (unsigned int)tx->periodWeight[phase][k][0] * vp[bpp * k + c]; }
				out[c] = (unsigned char)(s >> shift);
			}
			if (++phase == q) { phase = 0; base += p; }
		}
	}
}

#if defined(KVM_SCALE_NEON) || defined(KVM_SCALE_SSE2)
// Two rows at once for 4 byte pixels: the row sums of the two scaled rows are stored side by side for every source column,
// so the column weights are the same for every lane and the horizontal step needs one multiply per tap.
// Writes the row sums of the rows pa and pb, n bytes each, as 8 values per source pixel: the 4 bytes of pa, then the 4 bytes of pb.
static inline void kvm_scale_row_sum2(const unsigned char *pa, const unsigned short *ma, int na, const unsigned char *pb, const unsigned short *mb, int nb,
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
static inline void kvm_scale_quad4(const unsigned short *va, const unsigned short *vb, const unsigned short (*wa)[4], const unsigned short (*wb)[4],
	int taps, int shift, unsigned char *oa, unsigned char *ob)
{
	int k;
#if defined(KVM_SCALE_NEON)
	uint16x8_t sa = vmulq_n_u16(vld1q_u16(va), wa[0][0]), sb = vmulq_n_u16(vld1q_u16(vb), wb[0][0]);
	int16x8_t sh = vdupq_n_s16((int16_t)-shift);
	for (k = 1; k < taps; k++)
	{
		sa = vmlaq_n_u16(sa, vld1q_u16(va + 8 * k), wa[k][0]);
		sb = vmlaq_n_u16(sb, vld1q_u16(vb + 8 * k), wb[k][0]);
	}
	sa = vshlq_u16(sa, sh);
	sb = vshlq_u16(sb, sh);
	vst1_u8(oa, vmovn_u16(vcombine_u16(vget_low_u16(sa), vget_low_u16(sb))));
	vst1_u8(ob, vmovn_u16(vcombine_u16(vget_high_u16(sa), vget_high_u16(sb))));
#else
	__m128i sa = _mm_mullo_epi16(_mm_loadu_si128((const __m128i *)va), _mm_set1_epi16((short)wa[0][0]));
	__m128i sb = _mm_mullo_epi16(_mm_loadu_si128((const __m128i *)vb), _mm_set1_epi16((short)wb[0][0]));
	__m128i cnt = _mm_cvtsi32_si128(shift), r;
	for (k = 1; k < taps; k++)
	{
		sa = _mm_add_epi16(sa, _mm_mullo_epi16(_mm_loadu_si128((const __m128i *)(va + 8 * k)), _mm_set1_epi16((short)wa[k][0])));
		sb = _mm_add_epi16(sb, _mm_mullo_epi16(_mm_loadu_si128((const __m128i *)(vb + 8 * k)), _mm_set1_epi16((short)wb[k][0])));
	}
	sa = _mm_srl_epi16(sa, cnt);
	sb = _mm_srl_epi16(sb, cnt);
	r = _mm_packus_epi16(_mm_unpacklo_epi64(sa, sb), _mm_unpackhi_epi64(sa, sb));
	_mm_storel_epi64((__m128i *)oa, r);
	_mm_storel_epi64((__m128i *)ob, _mm_srli_si128(r, 8));
#endif
}

// The scaled pixels x0 up to x1 of two rows, oa from the rows pa and ob from the rows pb, 4 byte pixels, both lists with a period
static inline void kvm_scale_row2_period(const unsigned char *pa, const unsigned short *ma, int na, const unsigned char *pb, const unsigned short *mb, int nb,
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
			case 3: kvm_scale_quad4(va, vb, tx->periodWeight[phase], tx->periodWeight[phaseB], 3, shift, oa, ob); break;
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
				for (k = 0; k < taps; k++) { s += (unsigned int)tx->periodWeight[phase][k][0] * vp[8 * k + c]; t += (unsigned int)tx->periodWeight[phase][k][0] * vp[8 * k + 4 + c]; }
				oa[c] = (unsigned char)(s >> shift);
				ob[c] = (unsigned char)(t >> shift);
			}
			if (++phase == q) { phase = 0; base += p; }
		}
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
#if defined(KVM_SCALE_NEON) || defined(KVM_SCALE_SSE2)
	int period = (tx->period != 0 && ty->period != 0);
#else
	// Without SIMD the period path is slower than the general one, so it is only used with SSE2 or NEON
	int period = 0;
#endif

	for (y = y0; y < y1; y++)
	{
		const unsigned short *wy = ty->weight + (size_t)y * (size_t)ty->max;
		const unsigned char *rows = src + (ptrdiff_t)ty->start[y] * srcStride;
		unsigned char *out = dst + (ptrdiff_t)y * dstStride + (ptrdiff_t)x0 * bpp;
		if (half)
		{
			const unsigned char *p = rows + (ptrdiff_t)tx->start[x0] * bpp;
			if (x0 < x1) { kvm_scale_half_row(p, p + srcStride, out, x1 - x0, bpp); }
			continue;
		}
#if defined(KVM_SCALE_NEON) || defined(KVM_SCALE_SSE2)
		// Two rows at a time where there are two left, so the column weights are the same for every lane
		if (period && bpp == 4 && y + 1 < y1)
		{
			unsigned short ma[8], mb[8];
			for (j = 0; j < ty->count[y]; j++) { ma[j] = ty->periodWeight[y % ty->period][j][0]; }
			for (j = 0; j < ty->count[y + 1]; j++) { mb[j] = ty->periodWeight[(y + 1) % ty->period][j][0]; }
			kvm_scale_row2_period(rows, ma, ty->count[y], src + (ptrdiff_t)ty->start[y + 1] * srcStride, mb, ty->count[y + 1], srcStride,
				out, out + dstStride, tx, tx->periodShift + ty->periodShift, x0, x1);
			y++;
			continue;
		}
#endif
		if (period)
		{
			unsigned short my[8];
			for (j = 0; j < ty->count[y]; j++) { my[j] = ty->periodWeight[y % ty->period][j][0]; }
			kvm_scale_row_period(rows, srcStride, out, bpp, tx, my, ty->count[y], tx->periodShift + ty->periodShift, x0, x1);
			continue;
		}
		for (x = x0; x < x1; x++, out += bpp)
		{
			const unsigned short *wx = tx->weight + (size_t)x * (size_t)tx->max;
			// The weights of a pixel add up to KVM_SCALE_ONE squared, 2^24, so a sum of 8 bit values fits 32 bits
			unsigned int sum[4] = { 0, 0, 0, 0 };
			if (bpp == 4)
			{
				kvm_scale_pixel4(rows + (ptrdiff_t)tx->start[x] * 4, srcStride, wx, tx->count[x], wy, ty->count[y], out);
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
