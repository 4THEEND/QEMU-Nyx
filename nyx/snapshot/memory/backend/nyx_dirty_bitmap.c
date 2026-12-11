#include "qemu/osdep.h"

#include "qemu/bitmap.h"
#include "qemu/bitops.h"
#include "qemu/main-loop.h"
#include "exec/memory.h"
#include "exec/ram_addr.h"

#include "nyx/debug.h"
#include "nyx/helpers.h"
#include "nyx/snapshot/helper.h"
#include "nyx/snapshot/memory/backend/nyx_dirty_bitmap.h"

/* exec.c (QEMU_NYX): raw access to a DirtyBitmapSnapshot */
unsigned long *nyx_dirty_snapshot_bits(DirtyBitmapSnapshot *snap, ram_addr_t *start);

#define NYX_BM_MAX_REGIONS 16
#define NYX_BM_ALIGN       ((uint64_t)BITS_PER_LONG * TARGET_PAGE_SIZE)

typedef struct nyx_bm_region_s {
    MemoryRegion  *mr;        /* RAM MemoryRegion backing this shadow region */
    ram_addr_t     mr_offset; /* offset of the shadow region inside mr */
    uint64_t       size;
    uint64_t       npages;
    unsigned long *seen;      /* diagnostics */
} nyx_bm_region_t;

struct nyx_dirty_bitmap_s {
    uint8_t         num;
    nyx_bm_region_t r[NYX_BM_MAX_REGIONS];
};

enum { OP_DISCARD, OP_RESTORE, OP_SAVE_ROOT };

nyx_dirty_bitmap_t *nyx_dirty_bitmap_init(shadow_memory_t *shadow_memory_state)
{
    nyx_dirty_bitmap_t *self = g_new0(nyx_dirty_bitmap_t, 1);

    if (shadow_memory_state->ram_regions_num > NYX_BM_MAX_REGIONS) {
        nyx_abort("dirty bitmap: too many RAM regions (%d)\n",
                  shadow_memory_state->ram_regions_num);
    }

    for (uint8_t i = 0; i < shadow_memory_state->ram_regions_num; i++) {
        ram_region_t    *rr = &shadow_memory_state->ram_regions[i];
        nyx_bm_region_t *r  = &self->r[i];
        ram_addr_t       off = 0;

        r->mr = memory_region_from_host(rr->host_region_ptr, &off);
        if (!r->mr || !memory_region_is_ram(r->mr) || !r->mr->ram_block) {
            nyx_abort("dirty bitmap: no RAM MemoryRegion for region %d (%p)\n", i,
                      rr->host_region_ptr);
        }
        r->mr_offset = off;
        r->size      = rr->size;
        r->npages    = rr->size >> TARGET_PAGE_BITS;
        r->seen      = bitmap_new(r->npages);

        /* the snapshot/clear API works on whole bitmap words: a region that
         * does not start/end on a word would share words with its neighbours */
        ram_addr_t ram_addr = memory_region_get_ram_addr(r->mr) + off;
        if ((ram_addr % NYX_BM_ALIGN) || (r->size % NYX_BM_ALIGN)) {
            nyx_abort("dirty bitmap: region %d not aligned (ram_addr 0x%lx size 0x%lx)\n",
                      i, (uint64_t)ram_addr, r->size);
        }

        fprintf(stderr, "[NYX-BITMAP] region %d: gpa 0x%09lx-0x%09lx (%6lu MB) -> %s +0x%lx\n",
                i, rr->base, rr->base + rr->size, rr->size >> 20,
                memory_region_name(r->mr), (uint64_t)off);
    }
    self->num = shadow_memory_state->ram_regions_num;
    return self;
}

static uint32_t harvest(nyx_dirty_bitmap_t        *self,
                        shadow_memory_t           *sm,
                        snapshot_page_blocklist_t *blocklist,
                        int                        op)
{
    uint32_t n = 0;

    for (uint8_t i = 0; i < self->num; i++) {
        nyx_bm_region_t *r  = &self->r[i];
        ram_region_t    *rr = &sm->ram_regions[i];

        /* KVM_GET_DIRTY_LOG for this region (re-protects the pages), then
         * atomically take and clear the MIGRATION bits (KVM + QEMU writes) */
        DirtyBitmapSnapshot *snap =
            memory_region_snapshot_and_clear_dirty(r->mr, r->mr_offset, r->size,
                                                   DIRTY_MEMORY_MIGRATION);
        ram_addr_t     snap_start = 0;
        unsigned long *bits       = nyx_dirty_snapshot_bits(snap, &snap_start);

        ram_addr_t    base  = memory_region_get_ram_addr(r->mr) + r->mr_offset;
        unsigned long first = (base - snap_start) >> TARGET_PAGE_BITS;
        unsigned long end   = first + r->npages;

        for (unsigned long p = find_next_bit(bits, end, first); p < end;
             p = find_next_bit(bits, end, p + 1))
        {
            uint64_t off = (uint64_t)(p - first) << TARGET_PAGE_BITS;

            set_bit(p - first, r->seen);

            if (op == OP_DISCARD) {
                continue;
            }
            if (snapshot_page_blocklist_check_phys_addr(blocklist, rr->base + off)) {
                continue;
            }

            void *host = rr->host_region_ptr + off;

            if (op == OP_RESTORE) {
                void *src = (sm->incremental_enabled ? rr->incremental_region_ptr :
                                                       rr->snapshot_region_ptr) +
                            off;
                memcpy(host, src, TARGET_PAGE_SIZE);
            } else { /* OP_SAVE_ROOT */
                shadow_memory_track_dirty_root_pages(sm, off, i);
                memcpy(rr->incremental_region_ptr + off, host, TARGET_PAGE_SIZE);
            }
            n++;
        }
        g_free(snap);
    }
    return n;
}

uint32_t nyx_snapshot_nyx_dirty_bitmap_restore(nyx_dirty_bitmap_t        *self,
                                               shadow_memory_t           *shadow_memory_state,
                                               snapshot_page_blocklist_t *blocklist)
{
    return harvest(self, shadow_memory_state, blocklist, OP_RESTORE);
}

void nyx_snapshot_nyx_dirty_bitmap_save_root_pages(nyx_dirty_bitmap_t        *self,
                                                   shadow_memory_t           *shadow_memory_state,
                                                   snapshot_page_blocklist_t *blocklist)
{
    harvest(self, shadow_memory_state, blocklist, OP_SAVE_ROOT);
}

void nyx_snapshot_nyx_dirty_bitmap_flush(nyx_dirty_bitmap_t *self,
                                         shadow_memory_t    *shadow_memory_state)
{
    harvest(self, shadow_memory_state, NULL, OP_DISCARD);
    nyx_dirty_bitmap_seen_reset(self);
}

int nyx_dirty_bitmap_seen(nyx_dirty_bitmap_t *self, shadow_memory_t *sm, uint64_t phys)
{
    if (!self) {
        return -1;
    }
    for (uint8_t i = 0; i < self->num; i++) {
        uint64_t b = sm->ram_regions[i].base, sz = sm->ram_regions[i].size;
        if (phys >= b && phys < b + sz) {
            return test_bit((phys - b) >> TARGET_PAGE_BITS, self->r[i].seen) ? 1 : 0;
        }
    }
    return -1;
}

void nyx_dirty_bitmap_seen_reset(nyx_dirty_bitmap_t *self)
{
    if (!self) {
        return;
    }
    for (uint8_t i = 0; i < self->num; i++) {
        bitmap_zero(self->r[i].seen, self->r[i].npages);
    }
}
