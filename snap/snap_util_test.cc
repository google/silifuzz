// Copyright 2026 The SiliFuzz Authors.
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

#include "./snap/snap_util.h"

#include <type_traits>
#include <utility>
#include <vector>

#include "gtest/gtest.h"
#include "./common/snapshot.h"
#include "./common/snapshot_test_enum.h"
#include "./common/snapshot_test_util.h"
#include "./snap/gen/relocatable_snap_generator.h"
#include "./snap/gen/snap_generator.h"
#include "./snap/snap.h"
#include "./snap/snap_relocator.h"
#include "./snap/testing/snap_test_snapshots.h"
#include "./util/arch.h"
#include "./util/checks.h"
#include "./util/misc_util.h"
#include "./util/mmapped_memory_ptr.h"
#include "./util/reg_checksum.h"
#include "./util/reg_checksum_util.h"
#include "./util/reg_group_set.h"
#include "./util/testing/status_macros.h"

namespace silifuzz {
namespace {

template <typename Arch>
class SnapToSnapshotTest : public ::testing::Test {};

using arch_typelist = ::testing::Types<ALL_ARCH_TYPES>;
TYPED_TEST_SUITE(SnapToSnapshotTest, arch_typelist);

// Generates and relocates a single-snap corpus from `snapshot`.
template <typename Arch>
MmappedMemoryPtr<const SnapCorpus<Arch>> GenerateRelocatedSingleSnap(
    const Snapshot& snapshot) {
  std::vector<Snapshot> snapshots;
  snapshots.push_back(snapshot.Copy());
  MmappedMemoryPtr<char> relocatable =
      GenerateRelocatableSnaps(Arch::architecture_id, snapshots);
  SnapRelocatorError error = SnapRelocatorError::kOk;
  MmappedMemoryPtr<const SnapCorpus<Arch>> relocated =
      SnapRelocator<Arch>::RelocateCorpus(std::move(relocatable),
                                          /*verify=*/true, &error);
  CHECK_EQ(ToInt(error), ToInt(SnapRelocatorError::kOk));
  CHECK_EQ(relocated->snaps.size, 1);
  return relocated;
}

// Verifies SnapToSnapshot() preserves a non-empty `end_state_register_checksum`
// (covering both GPR and architecture-specific extension register groups such
// as AVX-512 / SVE) across Snap generation and round-trip conversion back to
// `Snapshot`.
TYPED_TEST(SnapToSnapshotTest, PreservesNonEmptyRegisterChecksum) {
  Snapshot snapshot =
      MakeSnapRunnerTestSnapshot<TypeParam>(TestSnapshot::kEndsAsExpected);
  SnapifyOptions snapify_options =
      SnapifyOptions::V2InputRunOpts(snapshot.architecture_id());
  ASSERT_OK_AND_ASSIGN(Snapshot snapified, Snapify(snapshot, snapify_options));
  ASSERT_EQ(snapified.expected_end_states().size(), 1);

  RegisterChecksum<TypeParam> expected_checksum{};
  expected_checksum.register_groups.SetGPR(true);
  if constexpr (std::is_same_v<TypeParam, X86_64>) {
    expected_checksum.register_groups.SetAVX512(true);
  } else {
    expected_checksum.register_groups.SetSVEVectorWidth(16);
  }
  expected_checksum.checksum = 0x123456789abcdef0ULL;
  ASSERT_OK_AND_ASSIGN(const Snapshot::ByteData serialized_checksum,
                       SerializeRegisterChecksum(expected_checksum));

  Snapshot::EndState end_state = snapified.expected_end_states()[0];
  end_state.set_register_checksum(serialized_checksum);
  snapified.set_expected_end_states({end_state});

  MmappedMemoryPtr<const SnapCorpus<TypeParam>> relocated =
      GenerateRelocatedSingleSnap<TypeParam>(snapified);
  ASSERT_OK_AND_ASSIGN(
      Snapshot round_tripped,
      SnapToSnapshot(*relocated->snaps[0], TestSnapshotPlatform<TypeParam>()));

  ASSERT_EQ(round_tripped.expected_end_states().size(), 1);
  EXPECT_EQ(round_tripped.expected_end_states()[0].register_checksum(),
            serialized_checksum);
  ASSERT_OK_AND_ASSIGN(
      RegisterChecksum<TypeParam> decoded_checksum,
      DeserializeRegisterChecksum<TypeParam>(
          round_tripped.expected_end_states()[0].register_checksum()));
  EXPECT_EQ(decoded_checksum, expected_checksum);
  EXPECT_EQ(round_tripped, snapified);
}

// Verifies SnapToSnapshot() leaves `EndState::register_checksum()` empty when
// `Snap::end_state_register_checksum.register_groups` is empty.
TYPED_TEST(SnapToSnapshotTest, LeavesRegisterChecksumEmptyWhenUnset) {
  Snapshot snapshot =
      MakeSnapRunnerTestSnapshot<TypeParam>(TestSnapshot::kEndsAsExpected);
  SnapifyOptions snapify_options =
      SnapifyOptions::V2InputRunOpts(snapshot.architecture_id());
  ASSERT_OK_AND_ASSIGN(Snapshot snapified, Snapify(snapshot, snapify_options));
  ASSERT_EQ(snapified.expected_end_states().size(), 1);
  ASSERT_TRUE(snapified.expected_end_states()[0].register_checksum().empty());

  MmappedMemoryPtr<const SnapCorpus<TypeParam>> relocated =
      GenerateRelocatedSingleSnap<TypeParam>(snapified);
  ASSERT_OK_AND_ASSIGN(
      Snapshot round_tripped,
      SnapToSnapshot(*relocated->snaps[0], TestSnapshotPlatform<TypeParam>()));

  ASSERT_EQ(round_tripped.expected_end_states().size(), 1);
  EXPECT_TRUE(
      round_tripped.expected_end_states()[0].register_checksum().empty());
  EXPECT_EQ(round_tripped, snapified);
}

// Verifies SnapToSnapshot() ignores a non-zero `checksum` value when
// `register_groups` is empty (matching the contract documented on
// `Snap::end_state_register_checksum`).
TYPED_TEST(SnapToSnapshotTest,
           LeavesRegisterChecksumEmptyWhenGroupsEmptyWithNonZeroChecksum) {
  Snapshot snapshot =
      MakeSnapRunnerTestSnapshot<TypeParam>(TestSnapshot::kEndsAsExpected);
  SnapifyOptions snapify_options =
      SnapifyOptions::V2InputRunOpts(snapshot.architecture_id());
  ASSERT_OK_AND_ASSIGN(Snapshot snapified, Snapify(snapshot, snapify_options));

  MmappedMemoryPtr<const SnapCorpus<TypeParam>> relocated =
      GenerateRelocatedSingleSnap<TypeParam>(snapified);
  Snap<TypeParam> snap_with_ignored_checksum = *relocated->snaps[0];
  snap_with_ignored_checksum.end_state_register_checksum.register_groups =
      RegisterGroupSet<TypeParam>{};
  snap_with_ignored_checksum.end_state_register_checksum.checksum =
      0xdeadbeefcafebabeULL;

  ASSERT_OK_AND_ASSIGN(Snapshot round_tripped,
                       SnapToSnapshot(snap_with_ignored_checksum,
                                      TestSnapshotPlatform<TypeParam>()));

  ASSERT_EQ(round_tripped.expected_end_states().size(), 1);
  EXPECT_TRUE(
      round_tripped.expected_end_states()[0].register_checksum().empty());
  EXPECT_EQ(round_tripped, snapified);
}

}  // namespace
}  // namespace silifuzz
