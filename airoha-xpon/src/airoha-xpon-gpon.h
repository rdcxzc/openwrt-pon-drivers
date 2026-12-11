/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __AIROHA_XPON_GPON_H
#define __AIROHA_XPON_GPON_H

#include <linux/interrupt.h>
#include <linux/types.h>

struct airoha_xpon;
struct seq_file;

/* G.984.3 ONU activation states stored in ONU_STATE[2:0]. */
#define AIROHA_GPON_O1 1
#define AIROHA_GPON_O2 2
#define AIROHA_GPON_O3 3
#define AIROHA_GPON_O4 4
#define AIROHA_GPON_O5 5
#define AIROHA_GPON_O6 6
#define AIROHA_GPON_O7 7

/* ONU-ID 0xff addresses every ONU during serial-number discovery. */
#define AIROHA_GPON_BROADCAST_ID 0xff
#define AIROHA_GPON_ALL_ONU_ID   0xfe

#define AIROHA_GPON_PLOAM_WORDS 3
#define AIROHA_GPON_PLOAM_BYTES (AIROHA_GPON_PLOAM_WORDS * 4)
#define AIROHA_GPON_PASSWORD_LEN 10

int airoha_xpon_gpon_prepare(struct airoha_xpon *xpon);
int airoha_xpon_gpon_start_rx(struct airoha_xpon *xpon);
void airoha_xpon_gpon_stop_rx(struct airoha_xpon *xpon);
void airoha_xpon_gpon_mask_irqs(struct airoha_xpon *xpon);
bool airoha_xpon_gpon_los(struct airoha_xpon *xpon);
irqreturn_t airoha_xpon_gpon_irq(struct airoha_xpon *xpon);
irqreturn_t airoha_xpon_gpon_phy_irq(struct airoha_xpon *xpon);
void airoha_xpon_gpon_restart_mac(struct airoha_xpon *xpon,
                                  const char *reason);
void airoha_xpon_gpon_advance(struct airoha_xpon *xpon, u32 phy_events,
                              unsigned long *delay);
void airoha_xpon_gpon_counters_start(struct airoha_xpon *xpon);
void airoha_xpon_gpon_counters_update(struct airoha_xpon *xpon);
void airoha_xpon_gpon_set_onu_state(struct airoha_xpon *xpon, u8 state);
void airoha_xpon_gpon_debug_mac(struct airoha_xpon *xpon,
                                struct seq_file *m);

/* Shared data-path and control primitives used by ploam.c. */
int airoha_xpon_gpon_set_tcont(struct airoha_xpon *xpon, u8 index,
                               u16 alloc_id, bool valid);
int airoha_xpon_gpon_get_tcont(struct airoha_xpon *xpon, u8 index,
                               u16 *alloc_id, bool *valid);
int airoha_xpon_gpon_set_gem(struct airoha_xpon *xpon, u16 gem_id, bool valid,
                             bool encrypt);
void airoha_xpon_gpon_clear_tconts(struct airoha_xpon *xpon);
void airoha_xpon_gpon_clear_assignment(struct airoha_xpon *xpon);
int airoha_xpon_gpon_try_arm_upstream(struct airoha_xpon *xpon);
void airoha_xpon_gpon_disarm_upstream(struct airoha_xpon *xpon,
                                      const char *reason);
void airoha_xpon_gpon_send_dying_gasp(struct airoha_xpon *xpon);

#endif
