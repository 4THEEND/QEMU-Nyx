#pragma once

/*
 * Dirty-page tracking for the fast reload using KVM's dirty *bitmap*
 * (KVM_GET_DIRTY_LOG), through QEMU's DIRTY_MEMORY_MIGRATION client.
 *
 * This is the path QEMU uses for live migration: it combines
 *   - the pages KVM logged for guest (vCPU) writes, and
 *   - the pages QEMU itself wrote (DMA, Nyx hypercalls), marked by
 *     cpu_physical_memory_set_dirty_range() while global dirty logging is on.
 * No dirty ring, no Nyx-specific kernel interface.
 *
 * Enabled with NYX_DIRTY_BITMAP=1 (see accel/kvm/kvm-all.c).
 */

#include <stdbool.h>
#include <stdint.h>

#include "nyx/snapshot/memory/block_list.h"
#include "nyx/snapshot/memory/shadow_memory.h"

typedef struct nyx_dirty_bitmap_s nyx_dirty_bitmap_t;

nyx_dirty_bitmap_t *nyx_dirty_bitmap_init(shadow_memory_t *shadow_memory_state);

/* restore every page dirtied since the last call; returns the page count */
uint32_t nyx_snapshot_nyx_dirty_bitmap_restore(nyx_dirty_bitmap_t        *self,
                                               shadow_memory_t           *shadow_memory_state,
                                               snapshot_page_blocklist_t *blocklist);

/* incremental snapshot: copy dirty pages into the incremental area */
void nyx_snapshot_nyx_dirty_bitmap_save_root_pages(nyx_dirty_bitmap_t        *self,
                                                   shadow_memory_t           *shadow_memory_state,
                                                   snapshot_page_blocklist_t *blocklist);

/* drop every pending dirty bit (call when RAM == snapshot) */
void nyx_snapshot_nyx_dirty_bitmap_flush(nyx_dirty_bitmap_t *self,
                                         shadow_memory_t    *shadow_memory_state);

/* diagnostics: 1 = page reported since the last seen_reset, 0 = no,
 * -1 = address not covered */
int  nyx_dirty_bitmap_seen(nyx_dirty_bitmap_t *self, shadow_memory_t *shadow_memory_state,
                           uint64_t phys);
void nyx_dirty_bitmap_seen_reset(nyx_dirty_bitmap_t *self);
