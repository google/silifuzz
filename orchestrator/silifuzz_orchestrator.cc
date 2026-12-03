// Copyright 2022 The SiliFuzz Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#include "./orchestrator/silifuzz_orchestrator.h"

#include <algorithm>
#include <cstdint>
#include <random>
#include <string>
#include <utility>
#include <vector>

#include "absl/log/check.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/time/clock.h"
#include "absl/time/time.h"
#include "./orchestrator/corpus_util.h"
#include "./runner/driver/runner_driver.h"
#include "./runner/driver/runner_options.h"
#include "./util/checks.h"

namespace silifuzz {

namespace {
// Returns a string representation of StatusOr<RunResult>.
std::string RunResultToDebugString(const RunnerDriver::RunResult &run_result) {
  if (run_result.success()) {
    return "ok";
  }
  switch (run_result.execution_result().code) {
    case RunnerDriver::ExecutionResult::Code::kInternalError:
      return "internal_error";
    case RunnerDriver::ExecutionResult::Code::kSnapshotFailed:
      return "snap_fail";
    default:
      return "unknown";
  }
}
}  // namespace

NextCorpusGenerator::NextCorpusGenerator(int size, bool sequential_mode,
                                         int seed)
    : size_(size),
      sequential_mode_(sequential_mode),
      random_(seed),
      next_index_(0) {
  CHECK_GT(size_, 0);
}

int NextCorpusGenerator::operator()() {
  if (sequential_mode_) {
    return next_index_ < size_ ? next_index_++ : kEndOfStream;
  } else {
    return random_() % size_;
  }
}

absl::Duration ComputeWorkerThreadStaggerStep(
    int num_threads, absl::Duration desired_delay,
    absl::Duration max_stagger_window, absl::Duration remaining_duration) {
  if (num_threads <= 1 || desired_delay <= absl::ZeroDuration() ||
      max_stagger_window <= absl::ZeroDuration() ||
      remaining_duration <= absl::ZeroDuration()) {
    return absl::ZeroDuration();
  }
  const int64_t num_intervals = static_cast<int64_t>(num_threads) - 1;
  absl::Duration step = desired_delay;
  if (max_stagger_window != absl::InfiniteDuration()) {
    step = std::min(step, max_stagger_window / num_intervals);
  }
  if (remaining_duration != absl::InfiniteDuration()) {
    step = std::min(step,
                    remaining_duration /
                        (int64_t{kMaxStaggerDurationDivisor} * num_intervals));
  }
  return step;
}

absl::Time WorkerThreadDeadline(absl::Time deadline, int num_threads,
                                int thread_idx, absl::Duration stagger_step) {
  CHECK_GE(thread_idx, 0);
  CHECK_LT(thread_idx, num_threads);
  if (num_threads <= 1) {
    return deadline;
  }
  if (deadline == absl::InfiniteFuture() || deadline == absl::InfinitePast() ||
      stagger_step <= absl::ZeroDuration()) {
    return deadline;
  }
  const int64_t remaining_threads =
      static_cast<int64_t>(num_threads - 1) - thread_idx;
  if (remaining_threads == 0) {
    return deadline;
  }
  return deadline - stagger_step * remaining_threads;
}

// ==================================================================
//
// The main worker thread. Each such thread executes runners with corpora in a
// loop until it is told to stop.
void RunnerThread(CpuExecutionContext* ctx, const RunnerThreadArgs& args) {
  VLOG_INFO(0, "T", args.thread_idx, " started");
  const absl::Time thread_deadline = std::min(args.deadline, ctx->deadline());
  NextCorpusGenerator next_corpus_generator(
      args.corpora->shards.size(), args.runner_options.sequential_mode(),
      args.thread_idx);

  int iteration = 0;
  for (iteration = 0; !ctx->ShouldStop() && !args.cpus.empty(); iteration++) {
    absl::Time start_time = absl::Now();
    absl::Duration time_budget = thread_deadline - start_time;
    // Sub-microsecond values round down to {0, 0} in setitimer(ITIMER_REAL),
    // which disables the timer on Linux. Stop launching new runners once less
    // than 1ms remains in this thread's budget.
    if (time_budget < absl::Milliseconds(1)) {
      break;
    }
    RunnerOptions runner_options = args.runner_options;
    int target_cpu = args.cpus[iteration % args.cpus.size()];
    runner_options.set_cpu(target_cpu);
    runner_options.set_wall_time_budget(time_budget);
    VLOG_INFO(1, "T", args.thread_idx, " time budget ",
              absl::FormatDuration(time_budget));
    int shard_idx = next_corpus_generator();

    if (shard_idx == NextCorpusGenerator::kEndOfStream) {
      VLOG_INFO(0, "T", args.thread_idx,
                " Reached end of stream in sequential mode");
      // Stop the shared ExecutionContext (all threads and EventLoop()), not
      // just this worker. Per-thread deadline exits intentionally omit Stop()
      // so other workers continue until their own deadlines.
      ctx->Stop();
      break;
    }

    const InMemoryShard &shard = args.corpora->shards[shard_idx];
    RunnerDriver driver =
        RunnerDriver::ReadingRunner(args.runner, shard.file_path, shard.name);
    RunnerDriver::RunResult run_result = driver.Run(runner_options);

    absl::Duration elapsed_time = absl::Now() - start_time;

    std::string log_msg = absl::StrCat(
        "T", args.thread_idx, " cpu: ", target_cpu, " corpus: ", shard.name,
        " time: ", absl::ToInt64Seconds(elapsed_time),
        " exit_status: ", RunResultToDebugString(run_result));
    if (!run_result.execution_result().ok()) {
      LOG_ERROR(log_msg, " ", run_result.execution_result().DebugString());
      if (run_result.postfailure_checksum_status() ==
          RunnerPostfailureChecksumStatus::kMismatch) {
        LOG_ERROR("Snapshot checksum mismatch");
      }
    } else {
      VLOG_INFO(0, log_msg);
    }

    if (!ctx->OfferRunResult(std::move(run_result))) {
      LOG_ERROR(
          "T", args.thread_idx,
          " Result processing queue is stuck, some results won't be logged");
    }
  }

  VLOG_INFO(0, "T", args.thread_idx, " stopped after ", iteration,
            " iterations");
}

}  // namespace silifuzz
