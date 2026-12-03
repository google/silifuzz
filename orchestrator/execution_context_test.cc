// Copyright 2025 The SiliFuzz Authors.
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

#include "./orchestrator/execution_context.h"

#include <cstddef>
#include <thread>  // NOLINT

#include "gtest/gtest.h"
#include "absl/synchronization/mutex.h"
#include "absl/synchronization/notification.h"
#include "absl/time/clock.h"
#include "absl/time/time.h"
#include "./runner/driver/runner_driver.h"

namespace silifuzz {

class ExecutionContextTestPeer {
 public:
  static ExecutionContext<RunnerDriver::RunResult> CreateWithPollInterval(
      absl::Time deadline, int num_threads,
      const ExecutionContext<RunnerDriver::RunResult>::ResultCallback&
          result_cb,
      absl::Duration poll_interval) {
    return ExecutionContext<RunnerDriver::RunResult>(deadline, num_threads,
                                                     result_cb, poll_interval);
  }

  static size_t ResultQueueCapacity(
      const ExecutionContext<RunnerDriver::RunResult>& ctx) {
    absl::MutexLock l(ctx.mu_);
    return ctx.invocation_results_.capacity();
  }
};

namespace {

using CpuExecutionContext = ExecutionContext<RunnerDriver::RunResult>;

TEST(ExecutionContext, Simple) {
  int results_processed = 0;
  CpuExecutionContext ctx(
      absl::InfiniteFuture(), 1,
      [&results_processed](const RunnerDriver::RunResult& r) {
        results_processed++;
        return false;
      });
  ASSERT_TRUE(ctx.OfferRunResult(RunnerDriver::RunResult::Successful({})));
  ASSERT_FALSE(ctx.ShouldStop());
  EXPECT_EQ(results_processed, 0);
  ctx.ProcessResultQueue();
  EXPECT_EQ(results_processed, 1);
}

TEST(ExecutionContext, Expired) {
  CpuExecutionContext ctx(
      absl::InfinitePast(), 1,
      [](const RunnerDriver::RunResult& r) { return false; });
  ASSERT_TRUE(ctx.ShouldStop());
}

TEST(ExecutionContext, StopFast) {
  CpuExecutionContext ctx(
      absl::InfiniteFuture(), 1,
      [](const RunnerDriver::RunResult& r) { return true; });
  ASSERT_FALSE(ctx.ShouldStop());
  ASSERT_TRUE(ctx.OfferRunResult(RunnerDriver::RunResult::Successful({})));
  ctx.ProcessResultQueue();
  ASSERT_TRUE(ctx.ShouldStop());
}

TEST(ExecutionContext, QueueSizeLimit) {
  CpuExecutionContext ctx(
      absl::InfiniteFuture(), 1,
      [](const RunnerDriver::RunResult& r) { return false; });
  ASSERT_TRUE(ctx.OfferRunResult(RunnerDriver::RunResult::Successful({})));
  ASSERT_FALSE(ctx.OfferRunResult(RunnerDriver::RunResult::Successful({})));
  ctx.ProcessResultQueue();
}

TEST(ExecutionContext, Multithreaded) {
  int results_processed = 0;
  int posted = 0;
  CpuExecutionContext ctx(
      absl::InfiniteFuture(), 5,
      [&results_processed](const RunnerDriver::RunResult& r) {
        results_processed++;
        return false;
      });
  std::thread worker([&ctx, &posted]() {
    while (!ctx.ShouldStop()) {
      if (ctx.OfferRunResult(RunnerDriver::RunResult::Successful({}))) {
        posted++;
      }
      absl::SleepFor(absl::Milliseconds(100));
    }
  });
  std::thread alarm([&ctx]() {
    absl::SleepFor(absl::Seconds(1));
    ctx.Stop();
  });
  ctx.EventLoop();
  alarm.join();
  worker.join();
  ctx.ProcessResultQueue();
  ASSERT_TRUE(ctx.ShouldStop());
  ASSERT_EQ(posted, results_processed);
  ASSERT_GT(posted, 0);
}

// Verifies EventLoop() wakes at deadline without relying on poll_interval.
TEST(ExecutionContext, EventLoopExitsAtDeadline) {
  const absl::Time deadline = absl::Now() + absl::Milliseconds(100);
  CpuExecutionContext ctx = ExecutionContextTestPeer::CreateWithPollInterval(
      deadline, 1, [](const RunnerDriver::RunResult& r) { return false; },
      /*poll_interval=*/absl::InfiniteDuration());
  ctx.EventLoop();
  EXPECT_TRUE(ctx.ShouldStop());
  EXPECT_GE(absl::Now(), deadline);
}

// Verifies ProcessResultQueue() unlocks before invoking result_cb.
TEST(ExecutionContext, ProcessResultQueueAllowsConcurrentOffer) {
  absl::Notification entered_callback;
  absl::Notification offer_done;
  int results_processed = 0;
  CpuExecutionContext ctx(
      absl::InfiniteFuture(), 1, [&](const RunnerDriver::RunResult& r) {
        ++results_processed;
        if (results_processed == 1) {
          entered_callback.Notify();
          EXPECT_TRUE(
              offer_done.WaitForNotificationWithTimeout(absl::Seconds(5)));
        }
        return false;
      });

  ASSERT_TRUE(ctx.OfferRunResult(RunnerDriver::RunResult::Successful({})));
  std::thread producer([&]() {
    entered_callback.WaitForNotification();
    EXPECT_TRUE(ctx.OfferRunResult(RunnerDriver::RunResult::Successful({})));
    offer_done.Notify();
  });

  ctx.ProcessResultQueue();
  producer.join();
  EXPECT_EQ(results_processed, 1);

  ctx.ProcessResultQueue();
  EXPECT_EQ(results_processed, 2);

  // Draining an empty queue is a no-op.
  ctx.ProcessResultQueue();
  EXPECT_EQ(results_processed, 2);
}

// Verifies EventLoopUntil() wakes at cutoff on an idle queue without relying on
// poll_interval.
TEST(ExecutionContext, EventLoopUntilExitsAtCutoffOnIdleQueue) {
  CpuExecutionContext ctx = ExecutionContextTestPeer::CreateWithPollInterval(
      absl::InfiniteFuture(), 1,
      [](const RunnerDriver::RunResult& r) { return false; },
      /*poll_interval=*/absl::InfiniteDuration());
  const absl::Time cutoff = absl::Now() + absl::Milliseconds(100);
  ctx.EventLoopUntil(cutoff);
  EXPECT_FALSE(ctx.ShouldStop());
  EXPECT_GE(absl::Now(), cutoff);
}

// Verifies EventLoopUntil() processes queued results and wakes at cutoff
// without relying on poll_interval.
TEST(ExecutionContext, EventLoopUntilDrainsAndReturnsAtCutoff) {
  int results_processed = 0;
  CpuExecutionContext ctx = ExecutionContextTestPeer::CreateWithPollInterval(
      absl::InfiniteFuture(), 1,
      [&](const RunnerDriver::RunResult& r) {
        ++results_processed;
        return false;
      },
      /*poll_interval=*/absl::InfiniteDuration());
  ASSERT_TRUE(ctx.OfferRunResult(RunnerDriver::RunResult::Successful({})));
  const absl::Time cutoff = absl::Now() + absl::Milliseconds(200);
  ctx.EventLoopUntil(cutoff);
  EXPECT_FALSE(ctx.ShouldStop());
  EXPECT_GE(absl::Now(), cutoff);
  EXPECT_EQ(results_processed, 1);
}

// Verifies EventLoopUntil() drains queued results even if cutoff has passed.
TEST(ExecutionContext, EventLoopUntilDrainsWhenCutoffAlreadyPassed) {
  int results_processed = 0;
  CpuExecutionContext ctx(absl::InfiniteFuture(), 1,
                          [&](const RunnerDriver::RunResult& r) {
                            ++results_processed;
                            return false;
                          });
  ASSERT_TRUE(ctx.OfferRunResult(RunnerDriver::RunResult::Successful({})));
  ctx.EventLoopUntil(absl::InfinitePast());
  EXPECT_FALSE(ctx.ShouldStop());
  EXPECT_EQ(results_processed, 1);
}

// Verifies EventLoopUntil() exits early when result_cb requests a stop.
TEST(ExecutionContext, EventLoopUntilStopsEarlyOnCallback) {
  int results_processed = 0;
  CpuExecutionContext ctx(absl::InfiniteFuture(), 1,
                          [&](const RunnerDriver::RunResult& r) {
                            ++results_processed;
                            return true;
                          });
  ASSERT_TRUE(ctx.OfferRunResult(RunnerDriver::RunResult::Successful({})));
  ctx.EventLoopUntil(absl::InfiniteFuture());
  EXPECT_TRUE(ctx.ShouldStop());
  EXPECT_EQ(results_processed, 1);
}

// Verifies ProcessResultQueue() and EventLoopUntil() keep the internal queue
// reserved to at least num_threads after swapping.
TEST(ExecutionContext, ResultQueuePreservesCapacityAfterDraining) {
  constexpr int kNumThreads = 4;
  int results_processed = 0;
  CpuExecutionContext ctx(absl::InfiniteFuture(), kNumThreads,
                          [&](const RunnerDriver::RunResult& r) {
                            ++results_processed;
                            return results_processed == 3;
                          });
  EXPECT_GE(ExecutionContextTestPeer::ResultQueueCapacity(ctx), kNumThreads);

  ASSERT_TRUE(ctx.OfferRunResult(RunnerDriver::RunResult::Successful({})));
  ctx.ProcessResultQueue();
  EXPECT_EQ(results_processed, 1);
  EXPECT_GE(ExecutionContextTestPeer::ResultQueueCapacity(ctx), kNumThreads);

  ASSERT_TRUE(ctx.OfferRunResult(RunnerDriver::RunResult::Successful({})));
  ctx.EventLoopUntil(absl::InfinitePast());
  EXPECT_EQ(results_processed, 2);
  EXPECT_GE(ExecutionContextTestPeer::ResultQueueCapacity(ctx), kNumThreads);

  ASSERT_TRUE(ctx.OfferRunResult(RunnerDriver::RunResult::Successful({})));
  ctx.EventLoopUntil(absl::InfiniteFuture());
  EXPECT_EQ(results_processed, 3);
  EXPECT_GE(ExecutionContextTestPeer::ResultQueueCapacity(ctx), kNumThreads);
}

}  // namespace

}  // namespace silifuzz
