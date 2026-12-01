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

#include "./runner/snap_maker.h"

#include <string>
#include <utility>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "./common/memory_mapping.h"
#include "./common/memory_perms.h"
#include "./common/snapshot.h"
#include "./common/snapshot_test_enum.h"
#include "./player/trace_options.h"
#include "./runner/snap_maker_test_util.h"
#include "./snap/testing/snap_test_snapshots.h"
#include "./util/arch.h"
#include "./util/checks.h"
#include "./util/testing/status_macros.h"
#include "./util/testing/status_matchers.h"

namespace silifuzz {
namespace {
using silifuzz::DefaultSnapMakerOptionsForTest;
using silifuzz::FixSnapshotInTest;
using silifuzz::testing::IsOk;
using silifuzz::testing::StatusIs;
using ::testing::HasSubstr;
using ::testing::IsEmpty;

TEST(SnapMaker, AsExpected) {
  auto endsAsExpectedSnap =
      MakeSnapRunnerTestSnapshot<Host>(TestSnapshot::kEndsAsExpected);
  ASSERT_OK(FixSnapshotInTest(endsAsExpectedSnap));
}

TEST(SnapMaker, MemoryMismatchSnap) {
  auto memoryMismatchSnap =
      MakeSnapRunnerTestSnapshot<Host>(TestSnapshot::kMemoryMismatch);
  ASSERT_OK(FixSnapshotInTest(memoryMismatchSnap));
}

TEST(SnapMaker, RandomRegsMismatch) {
  auto regsMismatchRandomSnap =
      MakeSnapRunnerTestSnapshot<Host>(TestSnapshot::kRegsMismatchRandom);
  auto result_or = FixSnapshotInTest(regsMismatchRandomSnap);
  ASSERT_THAT(result_or, StatusIs(absl::StatusCode::kInternal,
                                  HasSubstr("non-deterministic")));
}

TEST(SnapMaker, SigSegvRead) {
  auto sigSegvReadSnap =
      MakeSnapRunnerTestSnapshot<Host>(TestSnapshot::kSigSegvReadFixable);
  ASSERT_OK_AND_ASSIGN(auto result, FixSnapshotInTest(sigSegvReadSnap));
  ASSERT_EQ(result.memory_mappings().size(),
            sigSegvReadSnap.memory_mappings().size() + 1)
      << "Expected Make to add 1 extra memory mapping";
  ASSERT_THAT(result.negative_memory_mappings(), IsEmpty());
}

TEST(SnapMaker, SigSegvExec) {
  const auto snapshot =
      MakeSnapRunnerTestSnapshot<Host>(TestSnapshot::kSigSegvExec);
  SnapMaker::Options options = DefaultSnapMakerOptionsForTest();
  TraceOptions trace_options;
  auto result_or = FixSnapshotInTest(snapshot, options, trace_options);
  EXPECT_THAT(result_or, StatusIs(absl::StatusCode::kInternal,
                                  HasSubstr("{SIG_SEGV/SEGV_CANT_EXEC}")));
}

TEST(SnapMaker, Idempotent) {
  auto memoryMismatchSnap =
      MakeSnapRunnerTestSnapshot<Host>(TestSnapshot::kMemoryMismatch);
  ASSERT_OK_AND_ASSIGN(auto result, FixSnapshotInTest(memoryMismatchSnap));
  ASSERT_OK_AND_ASSIGN(auto result2, FixSnapshotInTest(result));
  ASSERT_EQ(result2, result);
}

TEST(SnapMaker, SplitLock) {
#if !defined(__x86_64__)
  GTEST_SKIP() << "Splitlock detection implemented only on x86_64.";
#endif

  const auto splitLockSnap =
      MakeSnapRunnerTestSnapshot<Host>(TestSnapshot::kSplitLock);
  SnapMaker::Options options = DefaultSnapMakerOptionsForTest();
  TraceOptions trace_options;
  trace_options.x86_filter_split_lock = false;
  ASSERT_OK(FixSnapshotInTest(splitLockSnap, options, trace_options));

  trace_options.x86_filter_split_lock = true;
  auto result_or = FixSnapshotInTest(splitLockSnap, options, trace_options);
  EXPECT_THAT(result_or, StatusIs(absl::StatusCode::kInternal,
                                  HasSubstr("Split-lock insn")));
}

TEST(SnapMaker, ExitGroup) {
  auto exitGroupSnap =
      MakeSnapRunnerTestSnapshot<Host>(TestSnapshot::kExitGroup);
  absl::StatusOr<Snapshot> result = FixSnapshotInTest(exitGroupSnap);
  ASSERT_THAT(result.status(),
              StatusIs(absl::StatusCode::kInternal,
                       HasSubstr("Unlikely: snapshot kExitGroup had an "
                                 "undefined end state yet ran successfully")));
}

TEST(SnapMaker, MemoryAccess) {
#if !defined(__x86_64__)
  GTEST_SKIP() << "Memory access filter implemented only on x86_64.";
#endif

  const auto snapshot =
      MakeSnapRunnerTestSnapshot<Host>(TestSnapshot::kMemoryMismatch);
  SnapMaker::Options options = DefaultSnapMakerOptionsForTest();
  TraceOptions trace_options;
  trace_options.filter_memory_access = false;
  ASSERT_OK(FixSnapshotInTest(snapshot, options, trace_options));

  trace_options.filter_memory_access = true;
  auto result_or = FixSnapshotInTest(snapshot, options, trace_options);
  EXPECT_THAT(result_or, StatusIs(absl::StatusCode::kInternal,
                                  HasSubstr("Memory access not allowed")));
}

TEST(SnapMaker, CompatMode) {
  const auto snapshot =
      MakeSnapRunnerTestSnapshot<Host>(TestSnapshot::kSigSegvReadFixable);
  const auto snapshot2 = snapshot.Copy();

  SnapMaker::Options options = DefaultSnapMakerOptionsForTest();
  options.compatibility_mode = true;
  TraceOptions trace_options;
  ASSERT_OK_AND_ASSIGN(auto result,
                       FixSnapshotInTest(snapshot, options, trace_options));

  options.compatibility_mode = false;
  ASSERT_OK_AND_ASSIGN(auto result2,
                       FixSnapshotInTest(snapshot2, options, trace_options));
  EXPECT_EQ(result, result2);
  EXPECT_EQ(snapshot.memory_mappings(), snapshot2.memory_mappings());
}

TEST(SnapMaker, UnalignedExitStackPointer) {
#if !defined(__x86_64__)
  GTEST_SKIP()
      << "Unaligned exit stack pointer test implemented only on x86_64.";
#endif
  auto snapshot = MakeSnapRunnerTestSnapshot<Host>(
      TestSnapshot::kUalignedExitingStackPointer);
  SnapMaker::Options options = DefaultSnapMakerOptionsForTest();
  TraceOptions trace_options;
  EXPECT_OK(FixSnapshotInTest(snapshot, options, trace_options));
}

TEST(SnapMaker, FuzzingConfigNonconformance) {
  auto snapshot = MakeSnapRunnerTestSnapshot<Host>(
      TestSnapshot::kFuzzingConfigNonconformance);
  SnapMaker::Options options = DefaultSnapMakerOptionsForTest();
  options.enforce_fuzzing_config = false;
  TraceOptions trace_options;
  EXPECT_OK(FixSnapshotInTest(snapshot, options, trace_options));

  options.enforce_fuzzing_config = true;
  auto result_or = FixSnapshotInTest(snapshot, options, trace_options);
  EXPECT_THAT(
      result_or,
      StatusIs(absl::StatusCode::kInternal,
               HasSubstr("Snapshot does not conform to fuzzing config")));
}

TEST(SnapMaker, MakeArmIndirectBranchTest) {
#if !defined(__aarch64__)
  GTEST_SKIP() << "Skipping test for non-ARM64 architecture.";
#endif
  SnapMaker::Options options = DefaultSnapMakerOptionsForTest();
  const auto snapshot =
      MakeSnapRunnerTestSnapshot<Host>(TestSnapshot::kIndirectBranch);
  TraceOptions trace_options;
  trace_options.aarch64_filter_indirect_branches = false;
  EXPECT_OK(FixSnapshotInTest(snapshot, options, trace_options));

  trace_options.aarch64_filter_indirect_branches = true;
  auto result_or = FixSnapshotInTest(snapshot, options, trace_options);
  EXPECT_THAT(
      result_or,
      StatusIs(absl::StatusCode::kInternal,
               HasSubstr("Tracing failed: Has problematic instructions.")));
}

TEST(SnapMaker, MakeArmFpAndAdvancedSimdTest) {
#if !defined(__aarch64__)
  GTEST_SKIP() << "Skipping test for non-ARM64 architecture.";
#endif
  SnapMaker::Options options = DefaultSnapMakerOptionsForTest();
  const auto snapshot =
      MakeSnapRunnerTestSnapshot<Host>(TestSnapshot::kFpAndAdvancedSIMD);
  TraceOptions trace_options;
  trace_options.aarch64_filter_fp_and_advanced_simd = false;
  EXPECT_OK(FixSnapshotInTest(snapshot, options, trace_options));

  trace_options.aarch64_filter_fp_and_advanced_simd = true;
  auto result_or = FixSnapshotInTest(snapshot, options, trace_options);
  EXPECT_THAT(
      result_or,
      StatusIs(absl::StatusCode::kInternal,
               HasSubstr("Tracing failed: Has problematic instructions.")));
}

constexpr absl::string_view kStaticFilterError =
    "Snapshot contains problematic instructions.";
constexpr char kX86Nop = static_cast<char>(0x90);
constexpr char kX86Int3 = static_cast<char>(0xcc);
// `cs sgdt (%rax)` — a UMIP instruction encoding banned on x86_64.
constexpr absl::string_view kCsSgdt("\x2e\x0f\x01\x00", 4);

// Returns the first memory mapping in `snapshot` that is executable (when
// `executable` is true) or non-executable (when `executable` is false).
absl::StatusOr<MemoryMapping> FindMapping(const Snapshot& snapshot,
                                          bool executable) {
  for (const Snapshot::MemoryMapping& m : snapshot.memory_mappings()) {
    if (m.perms().Has(MemoryPerms::kExecutable) == executable) {
      return m;
    }
  }
  return absl::NotFoundError("No matching memory mapping found");
}

// Adds a new memory mapping `[start, start + size)` with `perms` to `snapshot`.
absl::Status AddMapping(Snapshot& snapshot, Snapshot::Address start,
                        Snapshot::ByteSize size, MemoryPerms perms) {
  MemoryMapping mapping = MemoryMapping::MakeSized(start, size, perms);
  RETURN_IF_NOT_OK(snapshot.can_add_memory_mapping(mapping));
  snapshot.add_memory_mapping(mapping);
  return absl::OkStatus();
}

// Removes all MemoryBytes chunks contained within `[range_start, range_limit)`
// in `snapshot`, leaving chunks outside that range untouched. Returns an error
// if any existing chunk only partially overlaps `[range_start, range_limit)`.
absl::Status ClearBytes(Snapshot& snapshot, Snapshot::Address range_start,
                        Snapshot::Address range_limit) {
  if (range_start > range_limit) {
    return absl::InvalidArgumentError(
        "ClearBytes range_start must be <= range_limit");
  }
  Snapshot::MemoryBytesList updated;
  for (const Snapshot::MemoryBytes& bytes : snapshot.memory_bytes()) {
    if (bytes.limit_address() <= range_start ||
        bytes.start_address() >= range_limit) {
      updated.push_back(bytes);
      continue;
    }
    if (bytes.start_address() < range_start ||
        bytes.limit_address() > range_limit) {
      return absl::InvalidArgumentError(
          "ClearBytes range partially overlaps an existing MemoryBytes chunk");
    }
  }
  return snapshot.ReplaceMemoryBytes(std::move(updated));
}

// Overwrites `[address, address + data.size())` inside an existing MemoryBytes
// chunk (preserving its chunk boundaries), or appends a new MemoryBytes chunk
// if that range is currently unwritten. Returns an error on partial overlap.
absl::Status WriteBytes(Snapshot& snapshot, Snapshot::Address address,
                        absl::string_view data) {
  if (data.empty()) {
    return absl::OkStatus();
  }
  const Snapshot::Address limit = address + data.size();
  Snapshot::MemoryBytesList updated;
  bool written = false;
  for (const Snapshot::MemoryBytes& bytes : snapshot.memory_bytes()) {
    if (bytes.limit_address() <= address || bytes.start_address() >= limit) {
      updated.push_back(bytes);
      continue;
    }
    if (bytes.start_address() <= address && bytes.limit_address() >= limit) {
      Snapshot::ByteData patched = bytes.byte_values();
      patched.replace(address - bytes.start_address(), data.size(), data.data(),
                      data.size());
      updated.emplace_back(bytes.start_address(), std::move(patched));
      written = true;
      continue;
    }
    return absl::InvalidArgumentError(
        "WriteBytes range partially overlaps an existing MemoryBytes chunk");
  }
  if (!written) {
    updated.emplace_back(address, Snapshot::ByteData(data));
  }
  return snapshot.ReplaceMemoryBytes(std::move(updated));
}

TEST(SnapMaker, X86StaticFilterExecutableVsData) {
#if !defined(__x86_64__)
  GTEST_SKIP() << "x86_64 static filter test only runs on x86_64.";
#endif
  Snapshot exec_snap =
      MakeSnapRunnerTestSnapshot<Host>(TestSnapshot::kEndsAsExpected);
  ASSERT_OK_AND_ASSIGN(MemoryMapping code,
                       FindMapping(exec_snap, /*executable=*/true));
  ASSERT_OK(WriteBytes(exec_snap, code.start_address(), kCsSgdt));
  EXPECT_THAT(FixSnapshotInTest(exec_snap),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr(kStaticFilterError)));

  Snapshot data_snap =
      MakeSnapRunnerTestSnapshot<Host>(TestSnapshot::kEndsAsExpected);
  ASSERT_OK_AND_ASSIGN(MemoryMapping data,
                       FindMapping(data_snap, /*executable=*/false));
  ASSERT_OK(WriteBytes(data_snap, data.start_address(), kCsSgdt));
  EXPECT_OK(FixSnapshotInTest(data_snap));
}

TEST(SnapMaker, X86StaticFilterAcrossAdjacentChunks) {
#if !defined(__x86_64__)
  GTEST_SKIP() << "x86_64 static filter test only runs on x86_64.";
#endif
  // Clear the default single-page code chunk so WriteBytes creates two adjacent
  // 2-byte MemoryBytes chunks splitting `cs sgdt (%rax)` (`2e 0f` | `01 00`).
  Snapshot snapshot =
      MakeSnapRunnerTestSnapshot<Host>(TestSnapshot::kEndsAsExpected);
  ASSERT_OK_AND_ASSIGN(MemoryMapping code,
                       FindMapping(snapshot, /*executable=*/true));
  ASSERT_OK(ClearBytes(snapshot, code.start_address(), code.limit_address()));
  ASSERT_OK(WriteBytes(snapshot, code.start_address(), kCsSgdt.substr(0, 2)));
  ASSERT_OK(WriteBytes(snapshot, code.start_address() + 2, kCsSgdt.substr(2)));
  EXPECT_THAT(FixSnapshotInTest(snapshot),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr(kStaticFilterError)));
}

TEST(SnapMaker, X86StaticFilterAcrossZeroGap) {
#if !defined(__x86_64__)
  GTEST_SKIP() << "x86_64 static filter test only runs on x86_64.";
#endif
  // A single trailing 0x0F byte followed by an unwritten (zero-filled by
  // MAP_ANONYMOUS) executable gap forms `0x0f 0x00 0x00` (`sldt (%rax)`).
  // Adding a 1 GiB sparse executable mapping also verifies bounded-memory
  // scanning without eagerly allocating unwritten gaps.
  Snapshot snapshot =
      MakeSnapRunnerTestSnapshot<Host>(TestSnapshot::kEndsAsExpected);
  ASSERT_OK_AND_ASSIGN(MemoryMapping code,
                       FindMapping(snapshot, /*executable=*/true));
  constexpr Snapshot::ByteSize kSparseMappingSize = 1ULL << 30;
  ASSERT_OK(AddMapping(snapshot, code.limit_address(), kSparseMappingSize,
                       MemoryPerms::XR()));
  ASSERT_OK(ClearBytes(snapshot, code.start_address(), code.limit_address()));
  ASSERT_OK(
      WriteBytes(snapshot, code.start_address(), absl::string_view("\x0f", 1)));
  EXPECT_THAT(FixSnapshotInTest(snapshot),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr(kStaticFilterError)));
}

TEST(SnapMaker, X86StaticFilterAcrossAdjacentExecutableMappings) {
#if !defined(__x86_64__)
  GTEST_SKIP() << "x86_64 static filter test only runs on x86_64.";
#endif
  // A UMIP encoding (`sgdt (%rax)`, `0f 01 00`) split across the boundary
  // between two adjacent executable MemoryMappings with different permissions
  // (an XR mapping ending with `0x0f` followed immediately by an RWX mapping
  // starting with `0x01 0x00`) must be rejected.
  Snapshot snapshot =
      MakeSnapRunnerTestSnapshot<Host>(TestSnapshot::kEndsAsExpected);
  ASSERT_OK_AND_ASSIGN(MemoryMapping code,
                       FindMapping(snapshot, /*executable=*/true));
  ASSERT_OK(AddMapping(snapshot, code.limit_address(), snapshot.page_size(),
                       MemoryPerms::RWX()));
  ASSERT_OK(WriteBytes(snapshot, code.limit_address() - 1,
                       absl::string_view("\x0f", 1)));
  ASSERT_OK(WriteBytes(snapshot, code.limit_address(),
                       absl::string_view("\x01\x00", 2)));
  EXPECT_THAT(FixSnapshotInTest(snapshot),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr(kStaticFilterError)));
}

TEST(SnapMaker, X86StaticFilterChunkSpanningRwAndXr) {
#if !defined(__x86_64__)
  GTEST_SKIP() << "x86_64 static filter test only runs on x86_64.";
#endif
  // A single unnormalized MemoryBytes chunk spanning adjacent RW and XR pages:
  // UMIP bytes only in the RW half must pass; UMIP bytes in the XR half must be
  // rejected.
  Snapshot base =
      MakeSnapRunnerTestSnapshot<Host>(TestSnapshot::kEndsAsExpected);
  ASSERT_OK_AND_ASSIGN(MemoryMapping code,
                       FindMapping(base, /*executable=*/true));
  const Snapshot::ByteSize page_size = base.page_size();
  const Snapshot::Address rw_start = code.start_address() - page_size;
  ASSERT_OK(AddMapping(base, rw_start, page_size, MemoryPerms::RW()));
  Snapshot::ByteData combined = Snapshot::ByteData(page_size, '\0') +
                                Snapshot::ByteData(page_size, kX86Int3);
  combined[page_size] = kX86Nop;  // nop at entry point
  ASSERT_OK(ClearBytes(base, rw_start, code.limit_address()));
  ASSERT_OK(WriteBytes(base, rw_start, combined));

  SnapMaker::Options relaxed_opts = DefaultSnapMakerOptionsForTest();
  relaxed_opts.enforce_fuzzing_config = false;

  Snapshot rw_only_snap = base.Copy();
  ASSERT_OK(WriteBytes(rw_only_snap, rw_start, kCsSgdt));
  EXPECT_OK(FixSnapshotInTest(rw_only_snap, relaxed_opts));

  Snapshot xr_umip_snap = base.Copy();
  ASSERT_OK(WriteBytes(xr_umip_snap, code.start_address(), kCsSgdt));
  EXPECT_THAT(FixSnapshotInTest(xr_umip_snap, relaxed_opts),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr(kStaticFilterError)));
}

TEST(SnapMaker, X86StaticFilterConfigOverride) {
#if !defined(__x86_64__)
  GTEST_SKIP() << "x86_64 static filter test only runs on x86_64.";
#endif
  // Unaligned false-positive encoding (`jmp +15` = `e9 0f 00 00 00`, which
  // embeds `0f 00 00` inside the rel32 displacement) is rejected by default
  // and allowed when `umip_instructions_allowed` is true.
  Snapshot jmp_15_snap =
      MakeSnapRunnerTestSnapshot<Host>(TestSnapshot::kEndsAsExpected);
  ASSERT_OK_AND_ASSIGN(MemoryMapping code,
                       FindMapping(jmp_15_snap, /*executable=*/true));
  Snapshot::ByteData jmp_plus_15 = {static_cast<char>(0xe9), 0x0f, 0x00, 0x00,
                                    0x00};
  jmp_plus_15.append(15, kX86Nop);
  ASSERT_OK(WriteBytes(jmp_15_snap, code.start_address(), jmp_plus_15));
  const Snapshot::Address endpoint =
      jmp_15_snap.ExtractRip(jmp_15_snap.registers()) + jmp_plus_15.size();
  jmp_15_snap.set_expected_end_states(
      {Snapshot::EndState(Snapshot::Endpoint(endpoint))});

  EXPECT_THAT(FixSnapshotInTest(jmp_15_snap),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr(kStaticFilterError)));

  SnapMaker::Options allow_umip_opts = DefaultSnapMakerOptionsForTest();
  allow_umip_opts.x86_instruction_filter.umip_instructions_allowed = true;
  EXPECT_OK(FixSnapshotInTest(jmp_15_snap, allow_umip_opts));
}

}  // namespace
}  // namespace silifuzz
