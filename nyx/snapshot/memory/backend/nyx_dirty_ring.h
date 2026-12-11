#pragma once

#include "nyx/snapshot/memory/block_list.h"
#include "nyx/snapshot/memory/shadow_memory.h"
#include <stdbool.h>
#include <stdint.h>

struct kvm_dirty_gfn {
    uint32_t flags;
    uint32_t slot;
    uint64_t offset;
};

typedef struct slot_s {
    bool enabled; /* set if slot is not marked as read-only */

    uint8_t  region_id;     /* shadow_memory region id */
    uint64_t region_offset; /* shadow_memory region offset*/

    void *bitmap;

    uint64_t  bitmap_size; // remove me later
    uint64_t *stack;
    uint64_t  stack_ptr;

    /* NYX diagnostics */
    uint64_t gpa;   /* guest physical start of the KVM slot */
    uint64_t size;  /* KVM slot size in bytes */
    void    *seen;  /* pages reported by the ring since the last seen_reset */
} slot_t;

typedef struct nyx_dirty_ring_s {
    slot_t *kvm_region_slots;
    uint8_t kvm_region_slots_num;

} nyx_dirty_ring_t;

/* must be called before KVM_SET_USER_MEMORY_REGION & KVM_CREATE_VCPU */
void nyx_dirty_ring_early_init(int kvm_fd, int vm_fd);

/* must be called right after KVM_CREATE_VCPU */
void nyx_dirty_ring_pre_init(int kvm_fd, int vm_fd);

nyx_dirty_ring_t *nyx_dirty_ring_init(shadow_memory_t *shadow_memory);

uint32_t nyx_snapshot_nyx_dirty_ring_restore(nyx_dirty_ring_t *self,
                                             shadow_memory_t  *shadow_memory_state,
                                             snapshot_page_blocklist_t *blocklist);

void nyx_snapshot_nyx_dirty_ring_save_root_pages(nyx_dirty_ring_t *self,
                                                 shadow_memory_t *shadow_memory_state,
                                                 snapshot_page_blocklist_t *blocklist);

void nyx_snapshot_nyx_dirty_ring_flush(void);

void nyx_snapshot_nyx_dirty_ring_flush_and_collect(nyx_dirty_ring_t *self,
                                                   shadow_memory_t *shadow_memory_state,
                                                   snapshot_page_blocklist_t *blocklist);

/* NYX diagnostics: did the dirty ring report this guest-physical page since the
 * last nyx_dirty_ring_seen_reset()?  1 = yes, 0 = no, -1 = no enabled KVM slot
 * covers this address (the page can never be tracked by the ring). */
int  nyx_dirty_ring_seen(nyx_dirty_ring_t *self, uint64_t phys);
void nyx_dirty_ring_seen_reset(nyx_dirty_ring_t *self);

/* hardening: true once per anomaly (invalid entry, desync, count mismatch);
 * the caller must then do a full compare/restore of guest RAM */
bool     nyx_dirty_ring_take_anomaly(void);
uint64_t nyx_dirty_ring_anomaly_count(void);