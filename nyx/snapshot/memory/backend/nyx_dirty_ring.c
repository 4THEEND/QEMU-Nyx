#include "qemu/osdep.h"
#include <sys/ioctl.h>

#include "nyx/debug.h"
#include "nyx/helpers.h"
#include "nyx/snapshot/helper.h"
#include "nyx/snapshot/memory/backend/nyx_dirty_ring.h"

#include "sysemu/kvm.h"
#include "sysemu/kvm_int.h"

#include <linux/kvm.h>

#define FAST_IN_RANGE(address, start, end) (address < end && address >= start)

/* dirty ring specific defines */
#define KVM_DIRTY_LOG_PAGE_OFFSET 64
#define KVM_EXIT_DIRTY_RING_FULL  31
#define KVM_RESET_DIRTY_RINGS     _IO(KVMIO, 0xc7)
#define KVM_CAP_DIRTY_LOG_RING    192

/* global vars */
int                   dirty_ring_size            = 0;
int                   dirty_ring_max_size_global = 0;
struct kvm_dirty_gfn *kvm_dirty_gfns             = NULL; /* dirty ring mmap ptr */
uint32_t              kvm_dirty_gfns_index       = 0;
uint32_t              kvm_dirty_gfns_index_mask  = 0;


static int vm_enable_dirty_ring(int vm_fd, uint32_t ring_size)
{
    struct kvm_enable_cap cap = { 0 };

    cap.cap     = KVM_CAP_DIRTY_LOG_RING;
    cap.args[0] = ring_size;

    int ret = ioctl(vm_fd, KVM_ENABLE_CAP, &cap);
    if (ret != 0) {
        nyx_error("KVM_ENABLE_CAP ioctl failed\n");
    }

    return ring_size;
}

static int check_dirty_ring_size(int kvm_fd, int vm_fd)
{
    int ret = ioctl(kvm_fd, KVM_CHECK_EXTENSION, KVM_CAP_DIRTY_LOG_RING);
    if (ret < 0) {
        nyx_abort("KVM_CAP_DIRTY_LOG_RING failed (dirty ring not supported?)\n");
    }

    nyx_printf("Max Dirty Ring Size -> %d (Entries: %d)\n", ret,
               ret / (int)sizeof(struct kvm_dirty_gfn));

    uint64_t dirty_ring_max_size =
        ret; // kvm_dirty_ring_size * sizeof(struct kvm_dirty_gfn);

    /* DIRTY RING -> 1MB in size results in 256M trackable memory */
    ret = vm_enable_dirty_ring(vm_fd, dirty_ring_max_size);

    if (ret < 0) {
        nyx_abort("Enabling dirty ring (size: %ld) failed\n", dirty_ring_max_size);
    }

    dirty_ring_max_size_global = dirty_ring_max_size;
    return ret;
}

static void allocate_dirty_ring(int kvm_vcpu, int vm_fd)
{
    assert(dirty_ring_size);

    if (dirty_ring_size) {
        kvm_dirty_gfns = mmap(NULL, dirty_ring_size, PROT_READ | PROT_WRITE,
                              MAP_SHARED, kvm_vcpu,
                              PAGE_SIZE * KVM_DIRTY_LOG_PAGE_OFFSET);
        if (kvm_dirty_gfns == MAP_FAILED) {
            nyx_abort("Dirty ring mmap failed!\n");
        }
    }
    nyx_printf("Dirty ring mmap region located at %p\n", kvm_dirty_gfns);

    int ret = ioctl(vm_fd, KVM_RESET_DIRTY_RINGS, 0);
    assert(ret == 0);
}

/* pre_init operation */
void nyx_dirty_ring_early_init(int kvm_fd, int vm_fd)
{
    dirty_ring_size = check_dirty_ring_size(kvm_fd, vm_fd);
}

void nyx_dirty_ring_pre_init(int kvm_fd, int vm_fd)
{
    allocate_dirty_ring(kvm_fd, vm_fd);

    kvm_dirty_gfns_index = 0;
    kvm_dirty_gfns_index_mask =
        ((dirty_ring_max_size_global / sizeof(struct kvm_dirty_gfn)) - 1);
}

/* ---- hardening ----------------------------------------------------------
 * Any inconsistency between QEMU and KVM (invalid entry, index desync, reset
 * count mismatch) sets ring_anomaly. The restore then does one full
 * compare/restore of guest RAM (nyx_snapshot_debug_restore), so a missed page
 * can never survive, and QEMU never aborts or writes out of bounds.
 */
#ifndef KVM_DIRTY_GFN_F_DIRTY
#define KVM_DIRTY_GFN_F_DIRTY 0x1
#endif
#ifndef KVM_DIRTY_GFN_F_RESET
#define KVM_DIRTY_GFN_F_RESET 0x2
#endif

static bool     ring_anomaly;
static uint64_t ring_anomaly_count;

bool nyx_dirty_ring_take_anomaly(void)
{
    bool a       = ring_anomaly;
    ring_anomaly = false;
    return a;
}

uint64_t nyx_dirty_ring_anomaly_count(void)
{
    return ring_anomaly_count;
}

static void ring_flag_anomaly(const char *why, uint64_t a, uint64_t b)
{
    ring_anomaly = true;
    ring_anomaly_count++;
    /* print the first 20, then one line every 1000 */
    if (ring_anomaly_count <= 20 || ring_anomaly_count % 1000 == 0) {
        fprintf(stderr, "[NYX-RING] anomaly #%lu: %s (0x%lx, 0x%lx) -> full restore\n",
                ring_anomaly_count, why, a, b);
    }
}

/* QEMU's index points to an empty entry while KVM wrote elsewhere:
 * when both sides are in sync, the next entry KVM pushes is exactly at
 * QEMU's index, so a dirty entry anywhere else means a desync. */
static void dirty_ring_resync(void)
{
    uint32_t n = kvm_dirty_gfns_index_mask + 1;
    for (uint32_t i = 1; i < n; i++) {
        uint32_t idx   = kvm_dirty_gfns_index + i;
        uint32_t flags = __atomic_load_n(
            &kvm_dirty_gfns[idx & kvm_dirty_gfns_index_mask].flags, __ATOMIC_ACQUIRE);
        if (flags & KVM_DIRTY_GFN_F_DIRTY) {
            ring_flag_anomaly("index desync, jumping entries", i, idx);
            kvm_dirty_gfns_index = idx;
            return;
        }
    }
}

static inline void dirty_ring_collect(nyx_dirty_ring_t          *self,
                                      shadow_memory_t           *shadow_memory_state,
                                      snapshot_page_blocklist_t *blocklist,
                                      uint64_t                   slot,
                                      uint64_t                   gfn)
{
    /* address space != 0 (SMM) or garbage: never index with it */
    if (slot & 0xFFFF0000) {
        ring_flag_anomaly("entry with invalid address space", slot, gfn);
        return;
    }

    /* the slot id comes from KVM: never index past our table (heap corruption) */
    if ((slot & 0xFFFF) >= self->kvm_region_slots_num) {
        ring_flag_anomaly("entry for unknown slot", slot, gfn);
        return;
    }

    slot_t *kvm_region_slot = &self->kvm_region_slots[slot & 0xFFFF];

    if (gfn >= (kvm_region_slot->size >> 12)) {
        ring_flag_anomaly("gfn beyond slot", slot, gfn);
        return;
    }

    set_bit(gfn, (void *)kvm_region_slot->seen);

    if (!kvm_region_slot->enabled) {
        ring_flag_anomaly("write reported in read-only slot", slot, gfn);
        return;
    }

    if (test_and_set_bit(gfn, (void *)kvm_region_slot->bitmap) == false) {
        kvm_region_slot->stack[kvm_region_slot->stack_ptr] = gfn;
        kvm_region_slot->stack_ptr++;
    }
}

/* collect == false: only acknowledge the entries (pre-snapshot phase) */
static void dirty_ring_harvest(nyx_dirty_ring_t          *self,
                               shadow_memory_t           *shadow_memory_state,
                               snapshot_page_blocklist_t *blocklist,
                               int                        vm_fd,
                               bool                       collect)
{
    struct kvm_dirty_gfn *entry;
    int                   cleared = 0;

    entry = &kvm_dirty_gfns[kvm_dirty_gfns_index & kvm_dirty_gfns_index_mask];
    if ((__atomic_load_n(&entry->flags, __ATOMIC_ACQUIRE) & 0x3) == 0) {
        dirty_ring_resync();
    }

    for (uint32_t guard = 0; guard <= kvm_dirty_gfns_index_mask; guard++) {
        entry = &kvm_dirty_gfns[kvm_dirty_gfns_index & kvm_dirty_gfns_index_mask];
        uint32_t flags = __atomic_load_n(&entry->flags, __ATOMIC_ACQUIRE);

        if ((flags & 0x3) == 0) {
            break;
        }

        if (flags & KVM_DIRTY_GFN_F_DIRTY) {
            uint32_t slot = entry->slot;
            uint64_t off  = entry->offset;
            if (collect) {
                dirty_ring_collect(self, shadow_memory_state, blocklist, slot, off);
            }
            cleared++;
            __atomic_store_n(&entry->flags, flags | KVM_DIRTY_GFN_F_RESET,
                             __ATOMIC_RELEASE);
        } else {
            /* already harvested but never reset by KVM */
            ring_flag_anomaly("stale harvested entry", flags, kvm_dirty_gfns_index);
        }

        kvm_dirty_gfns_index++;
    }

    int ret = ioctl(vm_fd, KVM_RESET_DIRTY_RINGS, 0);
    if (ret != cleared) {
        ring_flag_anomaly("KVM_RESET_DIRTY_RINGS count mismatch (kvm, qemu)",
                          (uint64_t)ret, (uint64_t)cleared);
    }
}

static void dirty_ring_flush_and_collect(nyx_dirty_ring_t          *self,
                                         shadow_memory_t           *shadow_memory_state,
                                         snapshot_page_blocklist_t *blocklist,
                                         int                        vm_fd)
{
    dirty_ring_harvest(self, shadow_memory_state, blocklist, vm_fd, true);
}

static void dirty_ring_flush(int vm_fd)
{
    dirty_ring_harvest(NULL, NULL, NULL, vm_fd, false);
}

/* init operation */
nyx_dirty_ring_t *nyx_dirty_ring_init(shadow_memory_t *shadow_memory)
{
    nyx_dirty_ring_t *self = malloc(sizeof(nyx_dirty_ring_t));
    memset(self, 0, sizeof(nyx_dirty_ring_t));

    assert(kvm_state);


    KVMMemoryListener *kml = kvm_get_kml(0);
    KVMSlot           *mem;

    for (int i = 0; i < kvm_get_max_memslots(); i++) {
        mem = &kml->slots[i];

        if (mem->start_addr == 0 && mem->memory_size == 0) {
            break;
        }

        self->kvm_region_slots_num++;
    }

    self->kvm_region_slots = malloc(sizeof(slot_t) * self->kvm_region_slots_num);
    memset(self->kvm_region_slots, 0, sizeof(slot_t) * self->kvm_region_slots_num);

    for (int i = 0; i < kvm_get_max_memslots(); i++) {
        mem = &kml->slots[i];

        if (mem->start_addr == 0 && mem->memory_size == 0) {
            break;
        }

        self->kvm_region_slots[i].enabled = (mem->flags & KVM_MEM_READONLY) == 0;
        self->kvm_region_slots[i].bitmap  = calloc(1, BITMAP_SIZE(mem->memory_size) + 8);
        self->kvm_region_slots[i].stack   = calloc(1, DIRTY_STACK_SIZE(mem->memory_size) + 8);
        self->kvm_region_slots[i].seen    = calloc(1, BITMAP_SIZE(mem->memory_size) + 8);
        self->kvm_region_slots[i].gpa     = mem->start_addr;
        self->kvm_region_slots[i].size    = mem->memory_size;

        self->kvm_region_slots[i].bitmap_size = BITMAP_SIZE(mem->memory_size);

        self->kvm_region_slots[i].stack_ptr = 0;

        if (self->kvm_region_slots[i].enabled) {
            bool ram_region_found = false;
            for (int j = 0; j < shadow_memory->ram_regions_num; j++) {
                if (FAST_IN_RANGE(mem->start_addr, shadow_memory->ram_regions[j].base,
                                  (shadow_memory->ram_regions[j].base +
                                   shadow_memory->ram_regions[j].size)))
                {
                    assert(FAST_IN_RANGE((mem->start_addr + mem->memory_size - 1),
                                         shadow_memory->ram_regions[j].base,
                                         (shadow_memory->ram_regions[j].base +
                                          shadow_memory->ram_regions[j].size)));

                    self->kvm_region_slots[i].region_id = j;
                    self->kvm_region_slots[i].region_offset =
                        mem->start_addr - shadow_memory->ram_regions[j].base;
                    ram_region_found = true;
                    break;
                }
            }
            assert(ram_region_found);
        }
    }

    for (int i = 0; i < self->kvm_region_slots_num; i++) {
        slot_t *s = &self->kvm_region_slots[i];
        fprintf(stderr, "[NYX-RING] slot %d: gpa 0x%09lx-0x%09lx (%6lu MB) %s region %d off 0x%lx\n",
                i, s->gpa, s->gpa + s->size, s->size >> 20,
                s->enabled ? "rw" : "RO", s->region_id, s->region_offset);
    }
    for (int j = 0; j < shadow_memory->ram_regions_num; j++) {
        fprintf(stderr, "[NYX-RING] ram region %d: gpa 0x%09lx-0x%09lx (%6lu MB)\n", j,
                (uint64_t)shadow_memory->ram_regions[j].base,
                (uint64_t)(shadow_memory->ram_regions[j].base + shadow_memory->ram_regions[j].size),
                (uint64_t)shadow_memory->ram_regions[j].size >> 20);
    }

#ifdef DEBUG__PRINT_DIRTY_RING
    for (int i = 0; i < self->kvm_region_slots_num; i++) {
        nyx_debug("[%d].enabled       = %d\n", i, self->kvm_region_slots[i].enabled);
        nyx_debug("[%d].bitmap        = %p\n", i, self->kvm_region_slots[i].bitmap);
        nyx_debug("[%d].stack         = %p\n", i, self->kvm_region_slots[i].stack);
        nyx_debug("[%d].stack_ptr     = %ld\n", i,
                  self->kvm_region_slots[i].stack_ptr);
        if (self->kvm_region_slots[i].enabled) {
            nyx_debug("[%d].region_id     = %d\n", i,
                      self->kvm_region_slots[i].region_id);
            nyx_debug("[%d].region_offset = 0x%lx\n", i,
                      self->kvm_region_slots[i].region_offset);
        } else {
            nyx_debug("[%d].region_id     = -\n", i);
            nyx_debug("[%d].region_offset = -\n", i);
        }
    }
#endif

    dirty_ring_flush(kvm_get_vm_fd(kvm_state));
    return self;
}

static uint32_t restore_memory(nyx_dirty_ring_t          *self,
                               shadow_memory_t           *shadow_memory_state,
                               snapshot_page_blocklist_t *blocklist)
{
    uint32_t num_dirty_pages   = 0;
    void    *host_addr         = NULL;
    void    *snapshot_addr     = NULL;
    uint64_t physical_addr     = 0;
    uint64_t gfn               = 0;
    uint64_t entry_offset_addr = 0;

    for (uint8_t j = 0; j < self->kvm_region_slots_num; j++) {
        slot_t *kvm_region_slot = &self->kvm_region_slots[j];
        if (kvm_region_slot->enabled && kvm_region_slot->stack_ptr) {
            for (uint64_t i = 0; i < kvm_region_slot->stack_ptr; i++) {
                gfn = kvm_region_slot->stack[i];

                entry_offset_addr = kvm_region_slot->region_offset + (gfn << 12);

                physical_addr =
                    shadow_memory_state->ram_regions[kvm_region_slot->region_id].base +
                    entry_offset_addr;

                if (snapshot_page_blocklist_check_phys_addr(blocklist,
                                                            physical_addr) == true)
                {
                    clear_bit(gfn, (void *)kvm_region_slot->bitmap);
                    continue;
                }

                host_addr =
                    shadow_memory_state->ram_regions[kvm_region_slot->region_id]
                        .host_region_ptr +
                    entry_offset_addr;

                if (shadow_memory_state->incremental_enabled) {
                    snapshot_addr =
                        shadow_memory_state->ram_regions[kvm_region_slot->region_id]
                            .incremental_region_ptr +
                        entry_offset_addr;
                } else {
                    snapshot_addr =
                        shadow_memory_state->ram_regions[kvm_region_slot->region_id]
                            .snapshot_region_ptr +
                        entry_offset_addr;
                }

                memcpy(host_addr, snapshot_addr, TARGET_PAGE_SIZE);

                clear_bit(gfn, (void *)kvm_region_slot->bitmap);
                num_dirty_pages++;
            }
            kvm_region_slot->stack_ptr = 0;
        }
    }
    return num_dirty_pages;
}

static void save_root_pages(nyx_dirty_ring_t          *self,
                            shadow_memory_t           *shadow_memory_state,
                            snapshot_page_blocklist_t *blocklist)
{
    void    *host_addr         = NULL;
    void    *incremental_addr  = NULL;
    uint64_t physical_addr     = 0;
    uint64_t gfn               = 0;
    uint64_t entry_offset_addr = 0;

    for (uint8_t j = 0; j < self->kvm_region_slots_num; j++) {
        slot_t *kvm_region_slot = &self->kvm_region_slots[j];
        if (kvm_region_slot->enabled && kvm_region_slot->stack_ptr) {
            for (uint64_t i = 0; i < kvm_region_slot->stack_ptr; i++) {
                gfn = kvm_region_slot->stack[i];

                entry_offset_addr = kvm_region_slot->region_offset + (gfn << 12);

                physical_addr =
                    shadow_memory_state->ram_regions[kvm_region_slot->region_id].base +
                    entry_offset_addr;

                if (snapshot_page_blocklist_check_phys_addr(blocklist,
                                                            physical_addr) == true)
                {
                    clear_bit(gfn, (void *)kvm_region_slot->bitmap);
                    continue;
                }

                host_addr =
                    shadow_memory_state->ram_regions[kvm_region_slot->region_id]
                        .host_region_ptr +
                    entry_offset_addr;
                incremental_addr =
                    shadow_memory_state->ram_regions[kvm_region_slot->region_id]
                        .incremental_region_ptr +
                    entry_offset_addr;

                shadow_memory_track_dirty_root_pages(shadow_memory_state,
                                                     entry_offset_addr,
                                                     kvm_region_slot->region_id);
                memcpy(incremental_addr, host_addr, TARGET_PAGE_SIZE);

                clear_bit(gfn, (void *)kvm_region_slot->bitmap);
            }
            kvm_region_slot->stack_ptr = 0;
        }
    }
}

uint32_t nyx_snapshot_nyx_dirty_ring_restore(nyx_dirty_ring_t *self,
                                             shadow_memory_t  *shadow_memory_state,
                                             snapshot_page_blocklist_t *blocklist)
{
    dirty_ring_flush_and_collect(self, shadow_memory_state, blocklist,
                                 kvm_get_vm_fd(kvm_state));
    return restore_memory(self, shadow_memory_state, blocklist);
}

void nyx_snapshot_nyx_dirty_ring_save_root_pages(nyx_dirty_ring_t *self,
                                                 shadow_memory_t *shadow_memory_state,
                                                 snapshot_page_blocklist_t *blocklist)
{
    dirty_ring_flush_and_collect(self, shadow_memory_state, blocklist,
                                 kvm_get_vm_fd(kvm_state));
    save_root_pages(self, shadow_memory_state, blocklist);
}

void nyx_snapshot_nyx_dirty_ring_flush(void)
{
    dirty_ring_flush(kvm_get_vm_fd(kvm_state));
}

void nyx_snapshot_nyx_dirty_ring_flush_and_collect(nyx_dirty_ring_t *self,
                                                   shadow_memory_t *shadow_memory_state,
                                                   snapshot_page_blocklist_t *blocklist)
{
    dirty_ring_flush_and_collect(self, shadow_memory_state, blocklist,
                                 kvm_get_vm_fd(kvm_state));
}

int nyx_dirty_ring_seen(nyx_dirty_ring_t *self, uint64_t phys)
{
    if (!self) {
        return -1;
    }
    for (int i = 0; i < self->kvm_region_slots_num; i++) {
        slot_t *s = &self->kvm_region_slots[i];
        if (s->size && phys >= s->gpa && phys < s->gpa + s->size) {
            return test_bit((phys - s->gpa) >> 12, (void *)s->seen) ? 1 : 0;
        }
    }
    return -1;
}

void nyx_dirty_ring_seen_reset(nyx_dirty_ring_t *self)
{
    if (!self) {
        return;
    }
    for (int i = 0; i < self->kvm_region_slots_num; i++) {
        slot_t *s = &self->kvm_region_slots[i];
        memset(s->seen, 0, BITMAP_SIZE(s->size) + 8);
    }
}