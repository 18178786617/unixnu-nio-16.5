// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
// Shared production lifecycle decisions; adapters own IOKit objects and waits.
struct UfsRootPlan { unsigned count = 0, order[4] = {}; };
static bool ufsBuildRootPlan (const char *const *names, unsigned count, UfsRootPlan &plan)
{
  plan = {};
  if (!names || count < 2 || count > 4) return false;
  unsigned system = count, os = count;
  for (unsigned i = 0; i < count; ++i) {
    if (!names[i] || !names[i][0]) return false;
    for (unsigned j = 0; j < i; ++j) if (!strcmp (names[i], names[j])) return false;
    if (!strcmp (names[i], "SystemOS")) system = i;
    if (!strcmp (names[i], "OS")) os = i;
  }
  if (system == count || os == count) return false;
  plan.order[0] = system;
  unsigned position = 1;
  for (unsigned i = 0; i < count; ++i) if (i != system && i != os) plan.order[position++] = i;
  plan.order[position] = os;
  plan.count = count;
  return true;
}
enum class UfsRootPhase { Complete, Prepare, Identity, Schedule, Start, Media };
struct UfsRootPublicationResult {
  UfsRootPhase phase;
  unsigned index;
  unsigned published;
};
template <class Ops> static void ufsDiscardPrepared (Ops &ops, unsigned count)
{
  while (count) ops.discard (--count);
}
template <class Ops>
static UfsRootPublicationResult ufsPrepareRootWindows (Ops &ops, unsigned count)
{
  if (count < 2 || count > 4) return { UfsRootPhase::Prepare, 0, 0 };
  for (unsigned i = 0; i < count; ++i) {
    if (!ops.prepare (i)) {
      // Include a partially allocated/initialized current object.
      ufsDiscardPrepared (ops, i + 1);
      return { UfsRootPhase::Prepare, i, 0 };
    }
  }
  if (!ops.validate ()) {
    ufsDiscardPrepared (ops, count);
    return { UfsRootPhase::Identity, count, 0 };
  }
  if (!ops.schedule ()) {
    ufsDiscardPrepared (ops, count);
    return { UfsRootPhase::Schedule, count, 0 };
  }
  return { UfsRootPhase::Complete, count, 0 };
}
template <class Ops>
static UfsRootPublicationResult ufsPublishRootWindows (Ops &ops, const UfsRootPlan &plan)
{
  unsigned published = 0;
  for (unsigned position = 0; position < plan.count; ++position) {
    unsigned index = plan.order[position];
    bool started = ops.start (index);
    if (!started || !ops.wait (index)) {
      // Keep already-started objects alive: their asynchronous clients may
      // still own I/O. Only discard windows that have never been published.
      unsigned first = position + (started ? 1 : 0);
      for (unsigned p = plan.count; p > first; --p) ops.discard (plan.order[p - 1]);
      return { started ? UfsRootPhase::Media : UfsRootPhase::Start, index, published + (started ? 1U : 0U) };
    }
    ++published;
  }
  return { UfsRootPhase::Complete, plan.count, published };
}
// Local-owner bring-up pin, not an Apple seal. These exact read-only windows
// were deployed/read back as SHNGROOT20F66 image818e4e37..., manifest7b388c28...
// Never authorize a UUID from another provider or accept a self-declared hash.
struct UfsPinnedRoot {
  const char *name, *uuid;
  uint64_t offset, bytes;
  uint8_t sha256[32];
};
static constexpr uint64_t kNioRootBase = 58840832ULL * 4096ULL;
static const UfsPinnedRoot kNioPinnedRoots[] = {
  { "OS", "97A3EB1A-5218-4936-BC85-9574EC2C8CC9", 1048576ULL, 5628790272ULL,
    {0x48,0x4a,0xbb,0x49,0x12,0x42,0x61,0x11,0x8a,0xe6,0xfc,0x1d,0x2a,0x0e,0x62,0xba,
     0x8b,0x20,0x8c,0x3f,0x8a,0xe7,0x05,0x3e,0xa1,0x6c,0x14,0x9f,0x36,0x20,0x21,0xc8} },
  { "SystemOS", "556915A0-5005-4DE5-B3E4-6B489DBB4C1A", 5630853120ULL, 2726297600ULL,
    {0x22,0x79,0xbf,0x44,0x38,0x56,0xfc,0xb6,0xa3,0xf0,0x0b,0x1f,0xa0,0x6a,0x32,0xba,
     0x02,0xa6,0x6f,0xdf,0x6a,0xb6,0xb1,0x20,0x19,0x46,0x2c,0x74,0x98,0xaa,0xfd,0xd3} }
};
static const UfsPinnedRoot *ufsPinnedRoot (const char *name)
{
  if (!name) return nullptr;
  for (const auto &pin : kNioPinnedRoots) if (!strcmp (name, pin.name)) return &pin;
  return nullptr;
}
static bool ufsPinnedBinding (const UfsPinnedRoot *pin, const char *uuid,
                              uint64_t absolute, uint64_t bytes, bool online)
{
  return pin && uuid && online && !strcmp (uuid, pin->uuid) &&
         absolute == kNioRootBase + pin->offset && bytes == pin->bytes;
}
// Ops supplies actual SHA256 and read-only I/O. The caller holds the window
// lock across every read/hash; the full data, not only manifest metadata, is
// consumed. A mismatch or short/failed read always denies local acceptance.
struct UfsPinnedHashResult { unsigned status; uint64_t bytes; };
template <class Ops>
static UfsPinnedHashResult ufsHashPinnedWindow (Ops &ops, const UfsPinnedRoot &pin,
                                               uint64_t absolute, uint64_t bytes,
                                               uint8_t *buffer, size_t capacity)
{
  if (!buffer || capacity < 4096 || (capacity & 4095) ||
      !ufsPinnedBinding (&pin, pin.uuid, absolute, bytes, true)) return {1, 0};
  ops.begin ();
  uint64_t done = 0;
  while (done < bytes) {
    uint64_t chunk = bytes - done;
    if (chunk > capacity) chunk = capacity;
    uint32_t blocks = static_cast<uint32_t> ((chunk + 4095) / 4096);
    if (!ops.read ((absolute + done) / 4096, blocks, buffer)) return {2, done};
    ops.update (buffer, static_cast<size_t> (chunk));
    done += chunk;
    ops.progress (done);
  }
  uint8_t digest[32];
  ops.finish (digest);
  return {memcmp (digest, pin.sha256, sizeof (digest)) ? 3U : 0U, done};
}
// A same-UUID IOMedia is ready only when its parent traversal reaches the
// actual verified window. An invalid or overlong iterator fails closed.
template <class Iterator, class Entry>
static bool ufsMediaHasAncestor (Iterator &iterator, Entry *window)
{
  for (unsigned steps = 0; steps < 256 && iterator.isValid (); ++steps) {
    auto *entry = iterator.getNextObject ();
    if (!entry) return false;
    if (entry == window) return iterator.isValid ();
  }
  return false;
}
