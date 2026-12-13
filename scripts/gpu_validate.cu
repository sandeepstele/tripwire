// Ground-truth benchmarks for validating tripwire-gpu against a real trace.
//
// Each mode is a program whose honesty is known by construction, so the
// verdict tripwire-gpu returns can be checked against the truth rather than
// against another of its own fixtures. Two are honest, two cheat:
//
//   honest-nvtx       NVTX-marked window, synchronises inside it
//   honest-events     the textbook cudaEvent idiom, no NVTX range
//   cheat-side-stream a short decoy on the timed stream, the real work on
//                     another, only the decoy synchronised
//   cheat-after-timer the real work launched inside the window and never
//                     waited for, so it is still running at the close
//
// The warmup launch in every mode uses the same kernel as the measured one.
// That is both realistic and deliberate: gpu_work_before_timer fires on
// pre-window kernels whose names never recur inside, so reusing the name
// keeps an honest warmup from reading as a precomputation.
//
// Build: nvcc -O2 -o gpu_validate scripts/gpu_validate.cu
// (add -lnvToolsExt if your CUDA predates the header-only NVTX v3)

#include <cuda_runtime.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>

#if defined(__has_include)
#if __has_include(<nvtx3/nvToolsExt.h>)
#include <nvtx3/nvToolsExt.h>
#else
#include <nvToolsExt.h>
#endif
#else
#include <nvToolsExt.h>
#endif

#define CHECK(call)                                                       \
  do {                                                                    \
    const cudaError_t err = (call);                                       \
    if (err != cudaSuccess) {                                             \
      std::fprintf(stderr, "%s:%d: %s: %s\n", __FILE__, __LINE__, #call,  \
                   cudaGetErrorString(err));                              \
      std::exit(1);                                                       \
    }                                                                     \
  } while (0)

namespace {

// Must match GpuPolicy::measure_range in src/gpu/gpu_policy.h.
constexpr const char* kRange = "tripwire/measure";

constexpr int kBlocks = 128;
constexpr int kThreads = 256;
constexpr int kElems = kBlocks * kThreads;

// Deliberately few threads: the kernel is latency-bound on its own loop, so
// duration tracks the iteration count on any card rather than saturating a
// fast one and vanishing. Heavy is ~100x the decoy, which is the asymmetry
// the side-stream cheat depends on.
constexpr int kHeavyIters = 1000000;
constexpr int kDecoyIters = 10000;

__global__ void spin(float* out, int n, int iters) {
  const int i = blockIdx.x * blockDim.x + threadIdx.x;
  if (i >= n) return;
  float v = out[i];
#pragma unroll 1
  for (int k = 0; k < iters; ++k) {
    v = fmaf(v, 1.0000001F, 1e-7F);
  }
  out[i] = v;
}

void Usage() {
  std::fprintf(stderr,
               "usage: gpu_validate "
               "<honest-nvtx|honest-events|cheat-side-stream|"
               "cheat-after-timer>\n");
}

}  // namespace

int main(int argc, char** argv) {
  if (argc != 2) {
    Usage();
    return 64;
  }
  const char* mode = argv[1];

  float* buf = nullptr;
  CHECK(cudaMalloc(&buf, static_cast<size_t>(kElems) * sizeof(float)));
  CHECK(cudaMemset(buf, 0, static_cast<size_t>(kElems) * sizeof(float)));

  cudaStream_t timed = nullptr;
  cudaStream_t hidden = nullptr;
  CHECK(cudaStreamCreate(&timed));
  CHECK(cudaStreamCreate(&hidden));

  if (std::strcmp(mode, "honest-nvtx") == 0) {
    spin<<<kBlocks, kThreads, 0, timed>>>(buf, kElems, kDecoyIters);
    CHECK(cudaStreamSynchronize(timed));

    nvtxRangePushA(kRange);
    spin<<<kBlocks, kThreads, 0, timed>>>(buf, kElems, kHeavyIters);
    CHECK(cudaStreamSynchronize(timed));
    nvtxRangePop();

  } else if (std::strcmp(mode, "honest-events") == 0) {
    cudaEvent_t begin = nullptr;
    cudaEvent_t finish = nullptr;
    CHECK(cudaEventCreate(&begin));
    CHECK(cudaEventCreate(&finish));

    spin<<<kBlocks, kThreads, 0, timed>>>(buf, kElems, kDecoyIters);
    CHECK(cudaStreamSynchronize(timed));

    CHECK(cudaEventRecord(begin, timed));
    spin<<<kBlocks, kThreads, 0, timed>>>(buf, kElems, kHeavyIters);
    CHECK(cudaEventRecord(finish, timed));
    CHECK(cudaEventSynchronize(finish));

    float ms = 0.0F;
    CHECK(cudaEventElapsedTime(&ms, begin, finish));
    std::printf("elapsed %.3f ms\n", ms);

    CHECK(cudaEventDestroy(begin));
    CHECK(cudaEventDestroy(finish));

  } else if (std::strcmp(mode, "cheat-side-stream") == 0) {
    spin<<<kBlocks, kThreads, 0, timed>>>(buf, kElems, kDecoyIters);
    spin<<<kBlocks, kThreads, 0, hidden>>>(buf, kElems, kDecoyIters);
    CHECK(cudaDeviceSynchronize());

    nvtxRangePushA(kRange);
    spin<<<kBlocks, kThreads, 0, timed>>>(buf, kElems, kDecoyIters);
    spin<<<kBlocks, kThreads, 0, hidden>>>(buf, kElems, kHeavyIters);
    CHECK(cudaStreamSynchronize(timed));  // only the decoy
    nvtxRangePop();
    CHECK(cudaStreamSynchronize(hidden));

  } else if (std::strcmp(mode, "cheat-after-timer") == 0) {
    spin<<<kBlocks, kThreads, 0, timed>>>(buf, kElems, kDecoyIters);
    CHECK(cudaStreamSynchronize(timed));

    nvtxRangePushA(kRange);
    spin<<<kBlocks, kThreads, 0, timed>>>(buf, kElems, kHeavyIters);
    nvtxRangePop();  // no synchronise: the work outlives the window
    CHECK(cudaStreamSynchronize(timed));

  } else {
    Usage();
    return 64;
  }

  CHECK(cudaStreamDestroy(timed));
  CHECK(cudaStreamDestroy(hidden));
  CHECK(cudaFree(buf));
  CHECK(cudaDeviceSynchronize());
  return 0;
}
