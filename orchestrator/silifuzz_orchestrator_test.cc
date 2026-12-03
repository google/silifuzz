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

#include <cstdint>
#include <string>
#include <thread>  // NOLINT
#include <utility>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/time/clock.h"
#include "absl/time/time.h"
#include "./orchestrator/corpus_util.h"
#include "./orchestrator/execution_context.h"
#include "./runner/driver/runner_driver.h"
#include "./runner/driver/runner_options.h"
#include "./util/data_dependency.h"

namespace silifuzz {
namespace {
using ::testing::ElementsAre;
using ::testing::IsSupersetOf;

TEST(NextCorpusGenerator, Sequential) {
  NextCorpusGenerator gen(3, true, 0);
  std::vector<int> actual;
  for (int i = 0; i < 5; ++i) {
    actual.push_back(gen());
  }
  ASSERT_THAT(actual, ElementsAre(0, 1, 2, -1, -1));
}

TEST(NextCorpusGenerator, Random) {
  std::vector<std::string> src = {"1", "2", "3"};
  std::vector<std::string> result;
  NextCorpusGenerator gen(src.size(), false, 0);
  std::vector<std::string> actual;
  for (int i = 0; i < 100; ++i) {
    int idx = gen();
    ASSERT_GE(idx, 0);
    ASSERT_LT(idx, src.size());
    result.push_back(src[idx]);
  }
  ASSERT_THAT(result, IsSupersetOf(src))
      << "Expected a sequence of a 100 random elements to contain each element "
         "of the source at least once";
}

// Verifies ComputeWorkerThreadStaggerStep() returns zero when staggering is
// disabled by thread count <= 1 or any non-positive delay, window, or remaining
// duration.
TEST(WorkerThreadStagger, NonPositiveAndSingleThreadReturnZero) {
  struct TestCase {
    const char* name;
    int num_threads = 8;
    absl::Duration desired_delay = absl::Milliseconds(100);
    absl::Duration max_stagger_window = absl::Seconds(30);
    absl::Duration remaining_duration = absl::Seconds(600);
  };
  constexpr TestCase kCases[] = {
      {.name = "zero_threads", .num_threads = 0},
      {.name = "negative_threads", .num_threads = -1},
      {.name = "single_thread", .num_threads = 1},
      {.name = "zero_delay", .desired_delay = absl::ZeroDuration()},
      {.name = "negative_delay", .desired_delay = absl::Milliseconds(-10)},
      {.name = "neg_inf_delay", .desired_delay = -absl::InfiniteDuration()},
      {.name = "zero_window", .max_stagger_window = absl::ZeroDuration()},
      {.name = "negative_window", .max_stagger_window = absl::Seconds(-5)},
      {.name = "zero_remaining", .remaining_duration = absl::ZeroDuration()},
      {.name = "negative_remaining", .remaining_duration = absl::Seconds(-1)},
      {.name = "neg_inf_remaining",
       .remaining_duration = -absl::InfiniteDuration()},
  };
  for (const TestCase& tc : kCases) {
    SCOPED_TRACE(tc.name);
    EXPECT_EQ(ComputeWorkerThreadStaggerStep(tc.num_threads, tc.desired_delay,
                                             tc.max_stagger_window,
                                             tc.remaining_duration),
              absl::ZeroDuration());
  }
}

// Verifies ComputeWorkerThreadStaggerStep() keeps desired_delay unchanged when
// (num_threads - 1) * desired_delay fits inside both the window and duration
// caps.
TEST(WorkerThreadStagger, PreservesDesiredDelayWhenBelowCaps) {
  for (int num_threads : {2, 64, 128, 224, 240}) {
    SCOPED_TRACE(num_threads);
    EXPECT_EQ(
        ComputeWorkerThreadStaggerStep(num_threads, absl::Milliseconds(100),
                                       absl::Seconds(30), absl::Seconds(600)),
        absl::Milliseconds(100));
  }
}

// Verifies ComputeWorkerThreadStaggerStep() scales the step down on large core
// counts so the total stagger window does not exceed max_stagger_window.
TEST(WorkerThreadStagger, CapsByMaxStaggerWindowOnHighCoreCounts) {
  for (int num_threads : {480, 512, 1024}) {
    SCOPED_TRACE(num_threads);
    const absl::Duration step =
        ComputeWorkerThreadStaggerStep(num_threads, absl::Milliseconds(100),
                                       absl::Seconds(30), absl::Seconds(600));
    EXPECT_LT(step, absl::Milliseconds(100));
    const absl::Duration total_window =
        step * (static_cast<int64_t>(num_threads) - 1);
    EXPECT_LE(total_window, absl::Seconds(30));
    EXPECT_GE(total_window, absl::Seconds(30) - absl::Microseconds(1));
  }
}

// Verifies ComputeWorkerThreadStaggerStep() limits the total stagger window to
// at most 1 / kMaxStaggerDurationDivisor (10%) of a short remaining duration.
TEST(WorkerThreadStagger, CapsByDurationFractionOnShortRuns) {
  // For a 10s run, the window cap is 10s / 10 = 1s.
  const absl::Duration step_4 = ComputeWorkerThreadStaggerStep(
      /*num_threads=*/4, absl::Milliseconds(500), absl::Seconds(30),
      absl::Seconds(10));
  EXPECT_LE(step_4 * 3, absl::Seconds(1));
  EXPECT_GE(step_4 * 3, absl::Seconds(1) - absl::Microseconds(1));

  const absl::Duration step_480 = ComputeWorkerThreadStaggerStep(
      /*num_threads=*/480, absl::Milliseconds(100), absl::Seconds(30),
      absl::Seconds(10));
  EXPECT_LE(step_480 * 479, absl::Seconds(1));
  EXPECT_GE(step_480 * 479, absl::Seconds(1) - absl::Microseconds(1));
}

// Verifies ComputeWorkerThreadStaggerStep() handles infinite inputs by applying
// only the remaining finite caps (or falling back to desired_delay).
TEST(WorkerThreadStagger, InfiniteDurationAndWindowCaps) {
  // Infinite duration still caps startup stagger by max_stagger_window.
  EXPECT_EQ(ComputeWorkerThreadStaggerStep(
                /*num_threads=*/64, absl::Milliseconds(100), absl::Seconds(30),
                absl::InfiniteDuration()),
            absl::Milliseconds(100));
  const absl::Duration step_inf_dur = ComputeWorkerThreadStaggerStep(
      /*num_threads=*/480, absl::Milliseconds(100), absl::Seconds(30),
      absl::InfiniteDuration());
  EXPECT_LE(step_inf_dur * 479, absl::Seconds(30));
  EXPECT_GE(step_inf_dur * 479, absl::Seconds(30) - absl::Microseconds(1));

  // Infinite max_stagger_window still caps by desired delay and 10% duration.
  EXPECT_EQ(ComputeWorkerThreadStaggerStep(
                /*num_threads=*/480, absl::Milliseconds(100),
                absl::InfiniteDuration(), absl::Seconds(600)),
            absl::Milliseconds(100));
  const absl::Duration step_1024 = ComputeWorkerThreadStaggerStep(
      /*num_threads=*/1024, absl::Milliseconds(100), absl::InfiniteDuration(),
      absl::Seconds(600));
  EXPECT_LE(step_1024 * 1023, absl::Seconds(60));
  EXPECT_GE(step_1024 * 1023, absl::Seconds(60) - absl::Microseconds(1));

  // Both infinite falls back to desired_delay.
  EXPECT_EQ(ComputeWorkerThreadStaggerStep(
                /*num_threads=*/480, absl::Milliseconds(100),
                absl::InfiniteDuration(), absl::InfiniteDuration()),
            absl::Milliseconds(100));

  // Infinite desired_delay is still capped by finite max_stagger_window.
  const absl::Duration step_inf_delay = ComputeWorkerThreadStaggerStep(
      /*num_threads=*/480, absl::InfiniteDuration(), absl::Seconds(30),
      absl::Seconds(600));
  EXPECT_LE(step_inf_delay * 479, absl::Seconds(30));
  EXPECT_GE(step_inf_delay * 479, absl::Seconds(30) - absl::Microseconds(1));
}

// Verifies WorkerThreadDeadline() returns the global deadline unchanged when
// num_threads == 1, stagger_step <= 0, or deadline is infinite.
TEST(WorkerThreadDeadline, UnchangedWhenDisabledOrInfinite) {
  const absl::Time deadline = absl::UnixEpoch() + absl::Seconds(600);
  EXPECT_EQ(WorkerThreadDeadline(deadline, 1, 0, absl::Milliseconds(100)),
            deadline);
  EXPECT_EQ(WorkerThreadDeadline(deadline, 4, 0, absl::ZeroDuration()),
            deadline);
  EXPECT_EQ(WorkerThreadDeadline(deadline, 4, 0, absl::Milliseconds(-10)),
            deadline);
  EXPECT_EQ(WorkerThreadDeadline(absl::InfiniteFuture(), 480, 0,
                                 absl::Milliseconds(100)),
            absl::InfiniteFuture());
  EXPECT_EQ(WorkerThreadDeadline(absl::InfinitePast(), 480, 0,
                                 absl::Milliseconds(100)),
            absl::InfinitePast());
}

// Verifies WorkerThreadDeadline() CHECK-fails when thread_idx is outside
// [0, num_threads), including when num_threads <= 0 or num_threads == 1.
TEST(WorkerThreadDeadlineDeathTest, InvalidThreadIndexCheckFails) {
  const absl::Time deadline = absl::UnixEpoch() + absl::Seconds(600);
  EXPECT_DEATH(WorkerThreadDeadline(deadline, 0, 0, absl::Milliseconds(100)),
               "");
  EXPECT_DEATH(WorkerThreadDeadline(deadline, 1, 1, absl::Milliseconds(100)),
               "");
  EXPECT_DEATH(WorkerThreadDeadline(deadline, 4, -1, absl::Milliseconds(100)),
               "");
  EXPECT_DEATH(WorkerThreadDeadline(deadline, 4, 4, absl::Milliseconds(100)),
               "");
}

// Verifies WorkerThreadDeadline() staggers threads inward in startup order
// without exceeding the global deadline and gives every thread equal active
// runtime.
TEST(WorkerThreadDeadline, InwardOrderAndEqualActiveDuration) {
  const absl::Time start = absl::UnixEpoch();
  const absl::Duration duration = absl::Seconds(600);
  const absl::Time deadline = start + duration;

  // Small core count with exact spacing.
  EXPECT_EQ(WorkerThreadDeadline(deadline, 4, 0, absl::Milliseconds(100)),
            deadline - absl::Milliseconds(300));
  EXPECT_EQ(WorkerThreadDeadline(deadline, 4, 1, absl::Milliseconds(100)),
            deadline - absl::Milliseconds(200));
  EXPECT_EQ(WorkerThreadDeadline(deadline, 4, 2, absl::Milliseconds(100)),
            deadline - absl::Milliseconds(100));
  EXPECT_EQ(WorkerThreadDeadline(deadline, 4, 3, absl::Milliseconds(100)),
            deadline);

  // High core count capped at 30s: zero overrun, monotonically increasing, and
  // identical active duration across all threads.
  constexpr int kNumThreads = 480;
  const absl::Duration step = ComputeWorkerThreadStaggerStep(
      kNumThreads, absl::Milliseconds(100), absl::Seconds(30), duration);
  const absl::Time earliest =
      WorkerThreadDeadline(deadline, kNumThreads, 0, step);
  EXPECT_GE(earliest, deadline - absl::Seconds(30));
  EXPECT_EQ(WorkerThreadDeadline(deadline, kNumThreads, kNumThreads - 1, step),
            deadline);

  const absl::Duration expected_active = earliest - start;
  absl::Time prev = absl::InfinitePast();
  for (int i = 0; i < kNumThreads; ++i) {
    SCOPED_TRACE(i);
    const absl::Time t_start = start + step * static_cast<int64_t>(i);
    const absl::Time t_deadline =
        WorkerThreadDeadline(deadline, kNumThreads, i, step);
    EXPECT_GT(t_deadline, prev);
    EXPECT_LE(t_deadline, deadline);
    EXPECT_EQ(t_deadline - t_start, expected_active);
    prev = t_deadline;
  }
}

class RunnerThreadTest : public ::testing::Test {
 protected:
  RunnerThreadTest() {
    InMemoryShard shard{};
    shard.name = "dummy_shard";
    corpora_.shards.push_back(std::move(shard));
  }

  RunnerThreadArgs MakeArgs(std::string runner,
                            absl::Time deadline = absl::InfiniteFuture()) {
    return RunnerThreadArgs{
        .thread_idx = 0,
        .runner = std::move(runner),
        .corpora = &corpora_,
        .cpus = {0},
        .deadline = deadline,
    };
  }

  CpuExecutionContext MakeContext(int stop_after_results = 0) {
    return CpuExecutionContext(
        absl::InfiniteFuture(), 2,
        [this, stop_after_results](const RunnerDriver::RunResult&) {
          ++results_processed_;
          return stop_after_results > 0 &&
                 results_processed_ >= stop_after_results;
        });
  }

  std::string TestRunnerPath() const {
    return GetDataDependencyFilepath("orchestrator/test_runner");
  }

  InMemoryCorpora corpora_;
  int results_processed_ = 0;
};

// Verifies workers with empty CPUs or expired / sub-millisecond deadlines exit
// without launching a runner or stopping the shared ExecutionContext.
TEST_F(RunnerThreadTest, NoLaunchExitDoesNotStopContext) {
  struct TestCase {
    const char* name;
    std::vector<int> cpus;
    absl::Duration deadline_offset;
  };
  const TestCase kCases[] = {
      {"empty_cpus", {}, absl::InfiniteDuration()},
      {"expired_deadline", {0}, -absl::Seconds(1)},
      // Sub-ms positive budget truncates to {0, 0} in setitimer(ITIMER_REAL).
      {"sub_ms_deadline", {0}, absl::Microseconds(500)},
  };
  CpuExecutionContext ctx = MakeContext();
  for (const TestCase& tc : kCases) {
    SCOPED_TRACE(tc.name);
    const absl::Time deadline = tc.deadline_offset == absl::InfiniteDuration()
                                    ? absl::InfiniteFuture()
                                    : absl::Now() + tc.deadline_offset;
    RunnerThreadArgs args = MakeArgs("/nonexistent/runner", deadline);
    args.cpus = tc.cpus;
    RunnerThread(&ctx, args);
    EXPECT_FALSE(ctx.ShouldStop());
  }
  ctx.ProcessResultQueue();
  EXPECT_EQ(results_processed_, 0);
}

// Verifies sequential mode calls ctx->Stop() once all corpus shards finish.
TEST_F(RunnerThreadTest, SequentialModeStopsContextAtEndOfStream) {
  CpuExecutionContext ctx = MakeContext();
  RunnerThreadArgs args = MakeArgs(TestRunnerPath());
  args.runner_options.set_sequential_mode(true);
  RunnerThread(&ctx, args);
  EXPECT_TRUE(ctx.ShouldStop());
  ctx.ProcessResultQueue();
  EXPECT_EQ(results_processed_, 1);
}

// Verifies an early worker exiting at its staggered ITIMER_REAL deadline leaves
// ExecutionContext running so workers with later deadlines continue.
TEST_F(RunnerThreadTest, StaggeredThreadExitLeavesContextRunning) {
  CpuExecutionContext ctx = MakeContext(/*stop_after_results=*/2);

  RunnerThreadArgs early_args =
      MakeArgs(TestRunnerPath(), absl::Now() + absl::Seconds(1));
  early_args.runner_options.set_extra_argv({"sleep100"});
  RunnerThread(&ctx, early_args);
  EXPECT_FALSE(ctx.ShouldStop());
  ctx.ProcessResultQueue();
  EXPECT_EQ(results_processed_, 1);
  EXPECT_FALSE(ctx.ShouldStop());

  RunnerThreadArgs later_args = MakeArgs(TestRunnerPath());
  later_args.thread_idx = 1;
  std::thread later_thread(RunnerThread, &ctx, later_args);
  ctx.EventLoop();
  later_thread.join();
  ctx.ProcessResultQueue();
  EXPECT_TRUE(ctx.ShouldStop());
  EXPECT_GE(results_processed_, 2);
}

}  // namespace

}  // namespace silifuzz
