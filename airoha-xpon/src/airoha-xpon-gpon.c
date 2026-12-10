// SPDX-License-Identifier: GPL-2.0-only
/*
 * AN7581/AN7583 GPON MAC support.
 *
 * The GPON TC block has its own register window ("gpon" in the DT) and is
 * programmed with the G.984.3 state machine. The vendor MAC can answer serial
 * number requests and O3/O4 PLOAM itself once the SN_ONU message and the
 * O3/O4 control register are armed; software handles everything else through
 * the PLOAMd FIFO. Activation, T-CONT/GEM tables, and the downstream AES key
 * use the register layout recovered from the stock xpon.ko driver.
 */

#include <airoha-pon-frontend.h>
#include <linux/bitfield.h>
#include <linux/delay.h>
#include <linux/iopoll.h>
#include <linux/jiffies.h>
#include <linux/limits.h>
#include <linux/random.h>
#include <linux/seq_file.h>
#include <linux/string.h>
#include <linux/unaligned.h>

#include "airoha-xpon-gpon.h"
#include "airoha-xpon-private.h"

/* GPON MAC register offsets within the "gpon" resource window. */
#define AIROHA_GPON_ONU_ID               0x0000
#define AIROHA_GPON_GLOBAL_CONFIG        0x0004
#define AIROHA_GPON_INT_STATUS           0x0008
#define AIROHA_GPON_INT_ENABLE           0x000c
#define AIROHA_GPON_TCONT_ALLOC_ID_01    0x0020
#define AIROHA_GPON_TCONT_ALLOC_ID_EF    0x003c
#define AIROHA_GPON_GEM_CONFIG           0x0040
#define AIROHA_GPON_GEM_STATUS           0x0044
#define AIROHA_GPON_OMCI_GEM_PORT        0x0048
#define AIROHA_GPON_GEM_TABLE_INIT       0x004c
#define AIROHA_GPON_PLOAMU_FIFO_STATUS   0x0050
#define AIROHA_GPON_PLOAMU_FIFO_DATA     0x0054
#define AIROHA_GPON_PLOAMD_FIFO_STATUS   0x0058
#define AIROHA_GPON_PLOAMD_FIFO_DATA     0x005c
#define AIROHA_GPON_AES_SF_COUNTER       0x0060
#define AIROHA_GPON_AES_ACTIVE_KEY0      0x0064
#define AIROHA_GPON_AES_SHADOW_KEY0      0x0074
#define AIROHA_GPON_AES_KEY_SWITCH       0x0084
#define AIROHA_GPON_GUARD_BITS           0x0094
#define AIROHA_GPON_PREAMBLE_BITS        0x0098
#define AIROHA_GPON_TYPE3_COUNT          0x009c
#define AIROHA_GPON_DELIMITER_BITS       0x00a0
#define AIROHA_GPON_PREASSIGNED_DELAY    0x00a4
#define AIROHA_GPON_EQD                  0x00a8
#define AIROHA_GPON_ACTIVATION_PARAM     0x00ac
#define AIROHA_GPON_VENDOR_ID            0x00b0
#define AIROHA_GPON_VENDOR_SN            0x00b4
#define AIROHA_GPON_SN_ONU_INFO          0x00b8
#define AIROHA_GPON_ONU_STATE            0x00bc
#define AIROHA_GPON_MAC_BM_STOP          0x0160
#define AIROHA_GPON_TCONT_CMD            0x0180
#define AIROHA_GPON_TCONT_STATUS         0x0184
#define AIROHA_GPON_FLEXIBLE_CAP         0x0200
#define AIROHA_GPON_INTERNAL_DELAY       0x0208
#define AIROHA_GPON_RX_GEM_COUNTER       0x0300
#define AIROHA_GPON_RX_CRC_COUNTER       0x0304
#define AIROHA_GPON_RX_GTC_COUNTER       0x0308
#define AIROHA_GPON_TX_GEM_COUNTER       0x030c
#define AIROHA_GPON_TX_BST_COUNTER       0x0310
#define AIROHA_GPON_RX_GEM_HEC1_COUNTER  0x0330
#define AIROHA_GPON_RX_GEM_HEC2_COUNTER  0x0334
#define AIROHA_GPON_RX_GEM_HECUC_COUNTER 0x0338
#define AIROHA_GPON_PLOAMD_FILTER_O5     0x0360
#define AIROHA_GPON_MAC_SET              0x03a0
#define AIROHA_GPON_O3_O4_PLOAM_CTRL     0x03c4

/* ONU_ID register: low byte is the G.984 ONU-ID, bit 15 marks it valid. */
#define AIROHA_GPON_ONU_ID_MASK  GENMASK(7, 0)
#define AIROHA_GPON_ONU_ID_VALID BIT(15)

/* Set when the ONU reaches O5. */
#define AIROHA_GPON_GLOBAL_ACTIVE BIT(16)

/*
 * MAC and BM interface stops. The vendor driver uses bits 0/8 for the MAC
 * interface and 16/24 for the MAC-PHY interface; bit 4 gates the BM data
 * path and is cleared when ranging completes.
 */
#define AIROHA_GPON_MBI_RX_STOP      BIT(0)
#define AIROHA_GPON_MBI_TX_STOP      BIT(8)
#define AIROHA_GPON_BM_STOP          BIT(4)
#define AIROHA_GPON_MPI_RX_STOP      BIT(16)
#define AIROHA_GPON_MPI_TX_STOP      BIT(24)
#define AIROHA_GPON_MBI_MPI_STOP_MASK                           \
	(AIROHA_GPON_MBI_RX_STOP | AIROHA_GPON_MBI_TX_STOP |    \
	 AIROHA_GPON_BM_STOP | AIROHA_GPON_MPI_RX_STOP |        \
	 AIROHA_GPON_MPI_TX_STOP)
#define AIROHA_GPON_MPI_STOP_DONE_MASK (BIT(30) | BIT(31))

#define AIROHA_GPON_MAC_SET_RESET BIT(0)

/* SN_ONU information bit 17 arms the hardware response to SN requests. */
#define AIROHA_GPON_SN_ONU_AUTO BIT(17)
/* O3/O4 control bit 0 enables the hardware O3/O4 upstream PLOAM replies. */
#define AIROHA_GPON_O3O4_AUTO   BIT(0)

#define AIROHA_GPON_TCONT_CMD_WRITE BIT(31)
#define AIROHA_GPON_TCONT_VALID     BIT(27)
#define AIROHA_GPON_TCONT_INDEX     GENMASK(19, 16)
#define AIROHA_GPON_ALLOC_ID_MASK   GENMASK(11, 0)
#define AIROHA_GPON_TCONT_CMD_DONE  BIT(31)

#define AIROHA_GPON_GEM_CMD_WRITE BIT(31)
#define AIROHA_GPON_GEM_VALID     BIT(16)
#define AIROHA_GPON_GEM_ENCRYPT   BIT(17)
#define AIROHA_GPON_GEM_ID_MASK   GENMASK(11, 0)
#define AIROHA_GPON_GEM_CMD_DONE  BIT(31)

#define AIROHA_GPON_OMCI_GEM_VALID BIT(16)
#define AIROHA_GPON_OMCI_GEM_ID    GENMASK(11, 0)

#define AIROHA_GPON_FIFO_OVERRUN   BIT(31)
#define AIROHA_GPON_FIFO_USED_MASK GENMASK(7, 0)

/* PLOAMd/Ploamu data registers carry four wire bytes little-endian. */
#define AIROHA_GPON_PLOAM_WORD(_b, _o)                              \
	((u32)(_b)[(_o)] | (u32)(_b)[(_o) + 1] << 8 |             \
	 (u32)(_b)[(_o) + 2] << 16 | (u32)(_b)[(_o) + 3] << 24)

/* Downstream PLOAM message IDs (G.984.3). */
#define AIROHA_GPON_PLOAMD_UPSTREAM_OVERHEAD   0x01
#define AIROHA_GPON_PLOAMD_ASSIGN_ONU_ID       0x03
#define AIROHA_GPON_PLOAMD_RANGING_TIME        0x04
#define AIROHA_GPON_PLOAMD_DEACTIVATE          0x05
#define AIROHA_GPON_PLOAMD_DISABLE_SN          0x06
#define AIROHA_GPON_PLOAMD_ENCRYPTED_PORT_ID   0x08
#define AIROHA_GPON_PLOAMD_REQUEST_PASSWORD    0x09
#define AIROHA_GPON_PLOAMD_ASSIGN_ALLOC_ID     0x0a
#define AIROHA_GPON_PLOAMD_POPUP               0x0c
#define AIROHA_GPON_PLOAMD_REQUEST_KEY         0x0d
#define AIROHA_GPON_PLOAMD_CONFIGURE_PORT_ID   0x0e
#define AIROHA_GPON_PLOAMD_KEY_SWITCHING_TIME  0x13
#define AIROHA_GPON_PLOAMD_EXTENDED_BURST      0x14

/* Upstream PLOAM message IDs (G.984.3). */
#define AIROHA_GPON_PLOAMU_SERIAL_NUMBER 0x01
#define AIROHA_GPON_PLOAMU_PASSWORD      0x02
#define AIROHA_GPON_PLOAMU_REGISTRATION  0x03
#define AIROHA_GPON_PLOAMU_ACKNOWLEDGE   0x04
#define AIROHA_GPON_PLOAMU_KEY_REPORT    0x05

/* GPON interrupt bits in GPON_INT_STATUS/ENABLE. */
#define AIROHA_GPON_INT_PLOAMD_RECV   BIT(0)
#define AIROHA_GPON_INT_PLOAMU_SENT   BIT(1)
#define AIROHA_GPON_INT_SN_REQUEST    BIT(2)
#define AIROHA_GPON_INT_SN_SENT_O3    BIT(3)
#define AIROHA_GPON_INT_RANGING_REQ   BIT(4)
#define AIROHA_GPON_INT_SN_SENT_O4    BIT(5)
#define AIROHA_GPON_INT_SN_THRESHOLD  BIT(6)
#define AIROHA_GPON_INT_GEM_DELINEATE BIT(7)
#define AIROHA_GPON_INT_AES_SWITCHED  BIT(8)
#define AIROHA_GPON_INT_DYING_GASP    BIT(11)
#define AIROHA_GPON_INT_SN_REQ_O5     BIT(12)
#define AIROHA_GPON_INT_GRANT_ZERO    BIT(15)
#define AIROHA_GPON_INT_RX_ERROR      BIT(16)
#define AIROHA_GPON_INT_FIFO_ERROR    BIT(17)
#define AIROHA_GPON_INT_BURST_MISMATCH BIT(18)
#define AIROHA_GPON_INT_TX_LATE       BIT(19)
#define AIROHA_GPON_INT_PHY_RX_EOF    BIT(20)
#define AIROHA_GPON_INT_GEM_FRAG      BIT(21)
#define AIROHA_GPON_INT_BFIFO_FULL    BIT(22)
#define AIROHA_GPON_INT_SFIFO_FULL    BIT(23)
#define AIROHA_GPON_INT_EQD_DONE      BIT(24)
#define AIROHA_GPON_INT_DS_FEC_CHANGE BIT(25)
#define AIROHA_GPON_INT_US_FEC_CHANGE BIT(26)
#define AIROHA_GPON_INT_POPUP_O6      BIT(27)
#define AIROHA_GPON_INT_FWI           BIT(28)
#define AIROHA_GPON_INT_LWI           BIT(29)
#define AIROHA_GPON_INT_US_FEC_ERROR  BIT(31)

#define AIROHA_GPON_INT_ACTIVATION_MASK                              \
	(AIROHA_GPON_INT_PLOAMD_RECV | AIROHA_GPON_INT_SN_REQUEST |   \
	 AIROHA_GPON_INT_SN_SENT_O3 | AIROHA_GPON_INT_RANGING_REQ |   \
	 AIROHA_GPON_INT_SN_SENT_O4 | AIROHA_GPON_INT_SN_THRESHOLD |  \
	 AIROHA_GPON_INT_SN_REQ_O5 | AIROHA_GPON_INT_EQD_DONE |       \
	 AIROHA_GPON_INT_POPUP_O6 | AIROHA_GPON_INT_AES_SWITCHED)
#define AIROHA_GPON_INT_ERROR_MASK                                  \
	(AIROHA_GPON_INT_RX_ERROR | AIROHA_GPON_INT_FIFO_ERROR |    \
	 AIROHA_GPON_INT_BURST_MISMATCH | AIROHA_GPON_INT_TX_LATE |  \
	 AIROHA_GPON_INT_BFIFO_FULL | AIROHA_GPON_INT_SFIFO_FULL |   \
	 AIROHA_GPON_INT_GEM_DELINEATE | AIROHA_GPON_INT_US_FEC_ERROR)

/* GPON digital PON PHY uses RX mode 0 in RX_SYNC_CTRL[10:8]. */
#define AIROHA_GPON_PHY_RX_MODE_GPON 0

#define AIROHA_GPON_MAX_PLOAM_DRAIN 20
#define AIROHA_GPON_O6_RECOVERY_MS   500

static inline u32 airoha_gpon_read(struct airoha_xpon *xpon, u32 reg)
{
	return readl(xpon->gpon_base + reg);
}

static inline void airoha_gpon_write(struct airoha_xpon *xpon, u32 reg,
                                     u32 value)
{
	writel(value, xpon->gpon_base + reg);
}

static inline void airoha_gpon_update_bits(struct airoha_xpon *xpon, u32 reg,
                                           u32 mask, u32 value)
{
	u32 old_value = airoha_gpon_read(xpon, reg);

	airoha_gpon_write(xpon, reg, (old_value & ~mask) | (value & mask));
}

static bool airoha_xpon_gpon_active(struct airoha_xpon *xpon)
{
	return xpon->active_mode_valid &&
	       xpon->active_mode == AIROHA_XPON_MODE_GPON;
}

void airoha_xpon_gpon_set_onu_state(struct airoha_xpon *xpon, u8 state)
{
	if (!airoha_xpon_gpon_active(xpon))
		return;

	/* ONU_STATE[2:0] mirrors the G.984.3 O1..O7 state machine. */
	airoha_gpon_update_bits(xpon, AIROHA_GPON_ONU_STATE,
	                        GENMASK(2, 0), state);
	xpon->onu_state = state;
	airoha_xpon_leds_update(xpon);
}

static int airoha_gpon_wait_command(struct airoha_xpon *xpon, u32 reg,
                                    u32 done_mask)
{
	u32 value;

	return readl_poll_timeout_atomic(xpon->gpon_base + reg, value,
	                                 value & done_mask, 1, 3000);
}

static void airoha_xpon_gpon_stop_mac_interfaces(struct airoha_xpon *xpon,
                                                 const char *reason)
{
	u32 value;
	int ret;

	airoha_gpon_update_bits(xpon, AIROHA_GPON_MAC_BM_STOP,
	                        AIROHA_GPON_MBI_MPI_STOP_MASK,
	                        AIROHA_GPON_MBI_MPI_STOP_MASK);
	ret = readl_poll_timeout_atomic(
		xpon->gpon_base + AIROHA_GPON_MAC_BM_STOP, value,
		(value & AIROHA_GPON_MPI_STOP_DONE_MASK) ==
			AIROHA_GPON_MPI_STOP_DONE_MASK,
		1, 3000);
	if (ret)
		dev_warn_ratelimited(
			xpon->dev,
			"timed out stopping GPON MBI/MPI (%s), raw=0x%08x\n",
			reason, value);
}

static void airoha_xpon_gpon_release_mac_interfaces(struct airoha_xpon *xpon)
{
	airoha_gpon_update_bits(xpon, AIROHA_GPON_MAC_BM_STOP,
	                        AIROHA_GPON_MBI_MPI_STOP_MASK, 0);
}

/* ------------------------------------------------------------------ */
/* T-CONT and GEM tables                                              */
/* ------------------------------------------------------------------ */

int airoha_xpon_gpon_set_tcont(struct airoha_xpon *xpon, u8 index,
                               u16 alloc_id, bool valid)
{
	u16 field;

	if (index >= 16 || alloc_id > AIROHA_GPON_ALLOC_ID_MASK)
		return -EINVAL;

	/* T-CONT 0..15 are two 16-bit fields per 32-bit alloc-ID register. */
	field = alloc_id & AIROHA_GPON_ALLOC_ID_MASK;
	if (valid)
		field |= BIT(15);

	if (index & 1)
		airoha_gpon_update_bits(
			xpon,
			AIROHA_GPON_TCONT_ALLOC_ID_01 + (index / 2) * 4,
			GENMASK(31, 16), (u32)field << 16);
	else
		airoha_gpon_update_bits(
			xpon,
			AIROHA_GPON_TCONT_ALLOC_ID_01 + (index / 2) * 4,
			GENMASK(15, 0), field);

	return 0;
}

int airoha_xpon_gpon_get_tcont(struct airoha_xpon *xpon, u8 index,
                               u16 *alloc_id, bool *valid)
{
	u32 value;

	if (index >= 16)
		return -EINVAL;

	value = airoha_gpon_read(xpon,
	                         AIROHA_GPON_TCONT_ALLOC_ID_01 +
	                                 (index / 2) * 4);
	if (index & 1)
		value >>= 16;
	*alloc_id = value & AIROHA_GPON_ALLOC_ID_MASK;
	*valid = !!(value & BIT(15));
	return 0;
}

void airoha_xpon_gpon_clear_tconts(struct airoha_xpon *xpon)
{
	unsigned int i;

	for (i = 1; i < 16; i++)
		airoha_xpon_gpon_set_tcont(xpon, i, 0x3ff, false);

	/* The command port covers T-CONT 16..31; keep those entries invalid. */
	for (i = 16; i < 32; i++) {
		u32 command = AIROHA_GPON_TCONT_CMD_WRITE |
		              FIELD_PREP(AIROHA_GPON_TCONT_INDEX, i - 16) |
		              FIELD_PREP(AIROHA_GPON_ALLOC_ID_MASK, 0x3ff);

		airoha_gpon_write(xpon, AIROHA_GPON_TCONT_CMD, command);
		airoha_gpon_wait_command(xpon, AIROHA_GPON_TCONT_STATUS,
		                         AIROHA_GPON_TCONT_CMD_DONE);
	}
}

int airoha_xpon_gpon_set_gem(struct airoha_xpon *xpon, u16 gem_id, bool valid,
                             bool encrypt)
{
	u32 command;

	if (gem_id > AIROHA_GPON_GEM_ID_MASK)
		return -EINVAL;

	command = AIROHA_GPON_GEM_CMD_WRITE |
	          FIELD_PREP(AIROHA_GPON_GEM_ID_MASK, gem_id);
	if (valid)
		command |= AIROHA_GPON_GEM_VALID;
	/* Encrypted_Port-ID and OMCI can both request downstream AES. */
	if (valid &&
	    (encrypt || test_bit(gem_id, xpon->gpon.encrypted_gems)))
		command |= AIROHA_GPON_GEM_ENCRYPT;

	airoha_gpon_write(xpon, AIROHA_GPON_GEM_CONFIG, command);
	return airoha_gpon_wait_command(xpon, AIROHA_GPON_GEM_STATUS,
	                                AIROHA_GPON_GEM_CMD_DONE);
}

static void airoha_xpon_gpon_program_identity(struct airoha_xpon *xpon)
{
	const struct airoha_xpon_identity *identity =
		&xpon->identity.active_identity;

	/* GPON serial number: 4-byte vendor ID followed by 4-byte VSSN. */
	airoha_gpon_write(xpon, AIROHA_GPON_VENDOR_ID,
	                  airoha_xpon_bytes_to_u32(identity->serial_number));
	airoha_gpon_write(xpon, AIROHA_GPON_VENDOR_SN,
	                  airoha_xpon_bytes_to_u32(identity->serial_number + 4));
}

static void airoha_xpon_gpon_program_key(struct airoha_xpon *xpon,
                                         const u8 key[16])
{
	unsigned int i;

	/* Shadow key words are stored in reverse register order. */
	for (i = 0; i < 4; i++)
		airoha_gpon_write(xpon, AIROHA_GPON_AES_SHADOW_KEY0 + i * 4,
		                  get_unaligned_be32(key + (3 - i) * 4));
}

static int airoha_xpon_gpon_start_key_switch(struct airoha_xpon *xpon)
{
	u32 status;
	int ret;

	airoha_gpon_write(xpon, AIROHA_GPON_AES_KEY_SWITCH,
	                  airoha_gpon_read(xpon,
	                                   AIROHA_GPON_AES_KEY_SWITCH) |
	                          BIT(0));
	ret = readl_poll_timeout_atomic(
		xpon->gpon_base + AIROHA_GPON_AES_KEY_SWITCH, status,
		status & BIT(31), 1, 3000);
	if (ret) {
		dev_warn_ratelimited(xpon->dev,
		                     "GPON AES key switch timed out: 0x%08x\n",
		                     status);
		return ret;
	}

	return 0;
}

void airoha_xpon_gpon_disarm_upstream(struct airoha_xpon *xpon,
                                      const char *reason)
{
	int ret;

	WRITE_ONCE(xpon->tx_armed, false);
	airoha_xpon_update_omci_link(xpon);
	ret = airoha_pon_frontend_set_tx_enable(xpon->frontend, false);
	if (ret)
		dev_warn_ratelimited(
			xpon->dev,
			"failed to disable GPON burst gate (%s): %d\n", reason,
			ret);
}

int airoha_xpon_gpon_try_arm_upstream(struct airoha_xpon *xpon)
{
	int ret;

	if (READ_ONCE(xpon->tx_armed))
		return 0;
	if (READ_ONCE(xpon->stopping) || !xpon->optical_signal ||
	    !xpon->mac_initialized ||
	    !xpon->identity.active_identity.serial_configured)
		return 0;

	/*
	 * GPON bursts are gated by MAC grants. Opening the optical gate after
	 * the MAC is initialized also lets the hardware answer SN requests in
	 * O2/O3 without a software PLOAMu transaction.
	 */
	ret = airoha_pon_frontend_set_tx_enable(xpon->frontend, true);
	if (ret)
		return ret;
	WRITE_ONCE(xpon->tx_armed, true);
	airoha_xpon_update_omci_link(xpon);
	dev_info(xpon->dev,
	         "GPON upstream gate enabled; SN=%s, MAC O%u\n",
	         xpon->identity.active_identity.serial_source,
	         xpon->onu_state);
	return 0;
}

void airoha_xpon_gpon_clear_assignment(struct airoha_xpon *xpon)
{
	unsigned int i;

	airoha_xpon_omci_set_link(xpon->omci, false,
	                          AIROHA_GPON_BROADCAST_ID, 0);
	airoha_xpon_gpon_disarm_upstream(xpon, "clear-assignment");
	if (xpon->pon_netdev) {
		airoha_xpon_set_data_path_link(xpon, false);
		airoha_eth_pon_configure(xpon->pon_netdev, 0, 0, false);
	}

	airoha_gpon_update_bits(xpon, AIROHA_GPON_ONU_ID,
	                        AIROHA_GPON_ONU_ID_VALID |
	                                AIROHA_GPON_ONU_ID_MASK,
	                        AIROHA_GPON_BROADCAST_ID);
	airoha_gpon_update_bits(xpon, AIROHA_GPON_GLOBAL_CONFIG,
	                        AIROHA_GPON_GLOBAL_ACTIVE, 0);
	airoha_gpon_write(xpon, AIROHA_GPON_EQD, 0);
	airoha_gpon_update_bits(xpon, AIROHA_GPON_OMCI_GEM_PORT,
	                        AIROHA_GPON_OMCI_GEM_VALID |
	                                AIROHA_GPON_OMCI_GEM_ID,
	                        0);

	/* Serialize the table clear with OMCI data-path programming. */
	airoha_xpon_clear_tconts(xpon);
	mutex_lock(&xpon->ploam_lock);
	if (xpon->gpon.omci_gem_valid)
		airoha_xpon_gpon_set_gem(xpon, xpon->gpon.omci_gem_id,
		                         false, false);
	for (i = 0; i < xpon->data_path.count; i++)
		airoha_xpon_gpon_set_gem(
			xpon, xpon->data_path.entries[i].gem_id, false, false);
	mutex_unlock(&xpon->ploam_lock);
	bitmap_zero(xpon->gpon.encrypted_gems, 4096);

	xpon->gpon.omci_gem_id = 0;
	xpon->gpon.omci_gem_valid = false;
	xpon->gpon.data_key_valid = false;
	xpon->gpon.key_active = false;
	memzero_explicit(xpon->gpon.data_key, sizeof(xpon->gpon.data_key));
	xpon->gpon.eqd = 0;
	xpon->onu_id = AIROHA_GPON_BROADCAST_ID;
	xpon->service_ready = false;
	xpon->data_path.count = 0;
	WRITE_ONCE(xpon->data_path.pending_count, 0);
	atomic_set(&xpon->data_path_retry_pending, 0);
	xpon->data_path.configured = false;
}

/* ------------------------------------------------------------------ */
/* PLOAM transport                                                    */
/* ------------------------------------------------------------------ */

static int airoha_xpon_gpon_send_ploamu(struct airoha_xpon *xpon,
                                        const u8 message[12])
{
	u32 status;
	unsigned int i;

	if (!READ_ONCE(xpon->tx_armed))
		return -EACCES;

	status = airoha_gpon_read(xpon, AIROHA_GPON_PLOAMU_FIFO_STATUS);
	if (status & AIROHA_GPON_FIFO_OVERRUN)
		return -EOVERFLOW;

	for (i = 0; i < AIROHA_GPON_PLOAM_WORDS; i++)
		airoha_gpon_write(
			xpon, AIROHA_GPON_PLOAMU_FIFO_DATA,
			AIROHA_GPON_PLOAM_WORD(message, i * 4));
	xpon->gpon.ploamu_count++;

	return 0;
}

static void airoha_xpon_gpon_send_password(struct airoha_xpon *xpon)
{
	struct airoha_xpon_identity *identity =
		&xpon->identity.active_identity;
	u8 message[12] = {};

	message[0] = xpon->onu_id;
	message[1] = AIROHA_GPON_PLOAMU_PASSWORD;
	/* G.984.3 passwords are ten bytes; use Registration-ID if configured. */
	if (identity->registration_id_configured)
		memcpy(message + 2, identity->registration_id, 10);
	airoha_xpon_gpon_send_ploamu(xpon, message);
}

static void airoha_xpon_gpon_handle_ploamd(struct airoha_xpon *xpon,
                                           const u8 *message)
{
	u8 type = message[1];
	u8 dest = message[0];
	u32 value;
	int ret = 0;

	/* Discovery messages use ONU-ID 0xff until Assign_ONU_ID completes. */
	if (dest != AIROHA_GPON_BROADCAST_ID && dest != xpon->onu_id &&
	    dest != AIROHA_GPON_ALL_ONU_ID) {
		xpon->gpon.ploamd_rejected++;
		return;
	}

	switch (type) {
	case AIROHA_GPON_PLOAMD_UPSTREAM_OVERHEAD:
		/* b2 response time, b3/b4 preambles, b5 guard, b6 delimiter. */
		xpon->gpon.response_time = message[2];
		airoha_gpon_update_bits(xpon, AIROHA_GPON_ACTIVATION_PARAM,
		                        GENMASK(15, 0),
		                        xpon->gpon.response_time);
		airoha_gpon_write(
			xpon, AIROHA_GPON_PREAMBLE_BITS,
			(u32)message[3] | (u32)message[4] << 8);
		airoha_gpon_update_bits(xpon, AIROHA_GPON_GUARD_BITS,
		                        GENMASK(7, 0), message[5]);
		airoha_gpon_update_bits(xpon, AIROHA_GPON_DELIMITER_BITS,
		                        GENMASK(7, 0), message[6]);
		/*
		 * Pre-assigned delay: bit 13 of the byte-8 word selects the
		 * sign/flag bit and bytes 10..11 carry the delay value.
		 */
		value = airoha_gpon_read(xpon, AIROHA_GPON_PREASSIGNED_DELAY);
		value &= ~(BIT(31) | GENMASK(15, 0));
		if (message[9] & BIT(5))
			value |= BIT(31);
		value |= (s16)((message[10] << 8) | message[11]);
		airoha_gpon_write(xpon, AIROHA_GPON_PREASSIGNED_DELAY, value);
		airoha_xpon_set_onu_state(xpon, AIROHA_GPON_O3);
		break;
	case AIROHA_GPON_PLOAMD_ASSIGN_ONU_ID:
		if (xpon->onu_state != AIROHA_GPON_O3)
			break;
		if (!xpon->identity.active_identity.serial_configured ||
		    memcmp(message + 3,
		           xpon->identity.active_identity.serial_number, 8)) {
			xpon->gpon.ploamd_rejected++;
			return;
		}
		xpon->onu_id = message[2];
		airoha_gpon_update_bits(xpon, AIROHA_GPON_ONU_ID,
		                        AIROHA_GPON_ONU_ID_VALID |
		                                AIROHA_GPON_ONU_ID_MASK,
		                        AIROHA_GPON_ONU_ID_VALID |
		                                xpon->onu_id);
		xpon->gpon.registration_count++;
		airoha_xpon_set_onu_state(xpon, AIROHA_GPON_O4);
		dev_info(xpon->dev,
		         "GPON Assign_ONU_ID: ONU-ID=%u, entering O4\n",
		         xpon->onu_id);
		break;
	case AIROHA_GPON_PLOAMD_RANGING_TIME:
		value = get_unaligned_be32(message + 3);
		xpon->gpon.eqd = value;
		airoha_gpon_write(xpon, AIROHA_GPON_EQD, value);
		if (xpon->onu_state == AIROHA_GPON_O4 && !(message[2] & BIT(0))) {
			/* Absolute ranging completes O4 and opens the BM data path. */
			airoha_gpon_update_bits(xpon, AIROHA_GPON_GLOBAL_CONFIG,
			                        AIROHA_GPON_GLOBAL_ACTIVE,
			                        AIROHA_GPON_GLOBAL_ACTIVE);
			airoha_gpon_update_bits(xpon, AIROHA_GPON_MAC_BM_STOP,
			                        AIROHA_GPON_BM_STOP, 0);
			/*
			 * Stage the data key in the shadow registers. The OLT
			 * activates it later with Key_Switching_Time.
			 */
			if (xpon->gpon.data_key_valid)
				airoha_xpon_gpon_program_key(
					xpon, xpon->gpon.data_key);
			airoha_xpon_set_onu_state(xpon, AIROHA_GPON_O5);
			xpon->lifecycle = AIROHA_XPON_OPERATIONAL;
			airoha_xpon_update_omci_link(xpon);
			if (xpon->data_path.configured && xpon->pon_netdev)
				airoha_xpon_set_data_path_link(xpon, true);
			dev_info(xpon->dev,
			         "GPON Ranging_Time: absolute EqD=0x%08x, entering O5\n",
			         value);
		}
		break;
	case AIROHA_GPON_PLOAMD_ASSIGN_ALLOC_ID:
		if (xpon->onu_state != AIROHA_GPON_O5)
			break;
		value = ((message[2] & 0x3f) << 8) | message[3];
		if (message[4] == 0xff) {
			unsigned int i;

			for (i = 1; i < 16; i++) {
				u16 alloc;
				bool valid;

				if (!airoha_xpon_gpon_get_tcont(xpon, i, &alloc,
				                                &valid) &&
				    valid && alloc == value) {
					airoha_xpon_gpon_set_tcont(
						xpon, i, 0x3ff, false);
					break;
				}
			}
		} else if (message[4] == 0x01) {
			unsigned int i;

			for (i = 1; i < 16; i++) {
				u16 alloc;
				bool valid;

				if (airoha_xpon_gpon_get_tcont(xpon, i, &alloc,
				                                &valid))
					continue;
				if (valid && alloc == value)
					break;
				if (!valid) {
					airoha_xpon_gpon_set_tcont(
						xpon, i, value, true);
					break;
				}
			}
			if (i == 16)
				dev_warn_ratelimited(
					xpon->dev,
					"GPON no free T-CONT for Alloc-ID %u\n",
					value);
			if (READ_ONCE(xpon->data_path.pending_count))
				atomic_set(&xpon->data_path_retry_pending, 1);
			dev_info(xpon->dev,
			         "GPON Assign_Alloc-ID: %u\n", value);
		} else {
			ret = -EINVAL;
		}
		break;
	case AIROHA_GPON_PLOAMD_CONFIGURE_PORT_ID:
		/* Configure_Port-ID carries the OMCI GEM port. */
		value = ((message[2] & 0x0f) << 8) | message[3];
		xpon->gpon.omci_gem_id = value;
		xpon->gpon.omci_gem_valid = true;
		airoha_gpon_update_bits(xpon, AIROHA_GPON_OMCI_GEM_PORT,
		                        AIROHA_GPON_OMCI_GEM_VALID |
		                                AIROHA_GPON_OMCI_GEM_ID,
		                        AIROHA_GPON_OMCI_GEM_VALID |
		                                value);
		/* Make the OMCI GEM valid in the shared GEM port table. */
		ret = airoha_xpon_gpon_set_gem(xpon, value, true, false);
		airoha_xpon_update_omci_link(xpon);
		dev_info(xpon->dev, "GPON OMCI GEM port: %u\n", value);
		break;
	case AIROHA_GPON_PLOAMD_ENCRYPTED_PORT_ID:
		/* G.984.3 carries a 12-bit GEM Port-ID. */
		value = ((message[2] & 0x0f) << 8) | message[3];
		/* Bit 0 of the flags byte selects downstream encryption. */
		if (message[4] & BIT(0))
			set_bit(value, xpon->gpon.encrypted_gems);
		else
			clear_bit(value, xpon->gpon.encrypted_gems);
		ret = airoha_xpon_gpon_set_gem(xpon, value, true,
		                               !!(message[4] & BIT(0)));
		break;
	case AIROHA_GPON_PLOAMD_REQUEST_PASSWORD:
		airoha_xpon_gpon_send_password(xpon);
		break;
	case AIROHA_GPON_PLOAMD_REQUEST_KEY:
		get_random_bytes(xpon->gpon.data_key,
		                 sizeof(xpon->gpon.data_key));
		xpon->gpon.data_key_valid = true;
		airoha_xpon_gpon_program_key(xpon, xpon->gpon.data_key);
		break;
	case AIROHA_GPON_PLOAMD_KEY_SWITCHING_TIME:
		airoha_gpon_write(
			xpon, AIROHA_GPON_AES_SF_COUNTER,
			get_unaligned_be32(message + 2) & GENMASK(29, 0));
		if (xpon->gpon.data_key_valid &&
		    !airoha_xpon_gpon_start_key_switch(xpon))
			xpon->gpon.key_active = true;
		break;
	case AIROHA_GPON_PLOAMD_DEACTIVATE:
		xpon->gpon.deactivate_count++;
		atomic_set(&xpon->mac_restart_pending, 1);
		break;
	case AIROHA_GPON_PLOAMD_DISABLE_SN:
		xpon->onu_id = AIROHA_GPON_BROADCAST_ID;
		airoha_gpon_update_bits(xpon, AIROHA_GPON_ONU_ID,
		                        AIROHA_GPON_ONU_ID_VALID |
		                                AIROHA_GPON_ONU_ID_MASK,
		                        AIROHA_GPON_BROADCAST_ID);
		airoha_xpon_set_onu_state(xpon, AIROHA_GPON_O2);
		break;
	case AIROHA_GPON_PLOAMD_POPUP:
		if (xpon->onu_state == AIROHA_GPON_O5) {
			xpon->gpon.o6_since = jiffies;
			airoha_xpon_set_onu_state(xpon, AIROHA_GPON_O6);
		}
		break;
	case AIROHA_GPON_PLOAMD_EXTENDED_BURST:
		airoha_gpon_update_bits(xpon, AIROHA_GPON_TYPE3_COUNT,
		                        GENMASK(7, 0), message[2]);
		break;
	default:
		/* BER/PEE/PST/PonID/Swift_Popup/Sleep_Allow are informational. */
		break;
	}

	xpon->gpon.ploamd_count++;
	if (ret)
		xpon->gpon.ploamd_rejected++;
}

static unsigned int airoha_xpon_gpon_drain_ploamd(struct airoha_xpon *xpon)
{
	unsigned int count;

	mutex_lock(&xpon->ploam_lock);
	for (count = 0; count < AIROHA_GPON_MAX_PLOAM_DRAIN; count++) {
		u8 message[AIROHA_GPON_PLOAM_BYTES];
		u32 fifo_status, word;
		unsigned int i, used;

		fifo_status = airoha_gpon_read(
			xpon, AIROHA_GPON_PLOAMD_FIFO_STATUS);
		used = FIELD_GET(AIROHA_GPON_FIFO_USED_MASK, fifo_status);
		if (used < AIROHA_GPON_PLOAM_WORDS)
			break;

		for (i = 0; i < AIROHA_GPON_PLOAM_WORDS; i++) {
			word = airoha_gpon_read(xpon,
			                        AIROHA_GPON_PLOAMD_FIFO_DATA);
			message[i * 4] = word;
			message[i * 4 + 1] = word >> 8;
			message[i * 4 + 2] = word >> 16;
			message[i * 4 + 3] = word >> 24;
		}

		airoha_xpon_gpon_handle_ploamd(xpon, message);

		if (fifo_status & AIROHA_GPON_FIFO_OVERRUN)
			dev_warn_ratelimited(xpon->dev,
			                     "GPON PLOAMd FIFO overrun\n");
	}
	mutex_unlock(&xpon->ploam_lock);

	return count;
}

/* ------------------------------------------------------------------ */
/* Interrupt handling                                                 */
/* ------------------------------------------------------------------ */

void airoha_xpon_gpon_mask_irqs(struct airoha_xpon *xpon)
{
	if (!xpon->gpon_base)
		return;

	airoha_gpon_write(xpon, AIROHA_GPON_INT_ENABLE, 0);
	airoha_pon_phy_write(xpon, AIROHA_XGPON_PHY_INT_ENABLE, 0);
}

bool airoha_xpon_gpon_los(struct airoha_xpon *xpon)
{
	return !!(airoha_pon_phy_read(xpon, AIROHA_XGPON_PHY_SFP_STA) &
	          AIROHA_XGPON_PHY_SFP_RX_LOS);
}

void airoha_xpon_gpon_debug_mac(struct airoha_xpon *xpon, struct seq_file *m)
{
	seq_printf(m,
	           "interrupt_status: 0x%08x\n"
	           "interrupt_enable: 0x%08x\n"
	           "onu_id: 0x%08x\n"
	           "global_config: 0x%08x\n"
	           "onu_state: 0x%08x\n"
	           "mac_bm_stop: 0x%08x\n"
	           "ploamu_fifo_status: 0x%08x\n"
	           "ploamd_fifo_status: 0x%08x\n"
	           "eqd: 0x%08x\n"
	           "activation_param: 0x%08x\n"
	           "sn_onu_info: 0x%08x\n"
	           "o3_o4_ploam_ctrl: 0x%08x\n"
	           "aes_key_switch: 0x%08x\n",
	           airoha_gpon_read(xpon, AIROHA_GPON_INT_STATUS),
	           airoha_gpon_read(xpon, AIROHA_GPON_INT_ENABLE),
	           airoha_gpon_read(xpon, AIROHA_GPON_ONU_ID),
	           airoha_gpon_read(xpon, AIROHA_GPON_GLOBAL_CONFIG),
	           airoha_gpon_read(xpon, AIROHA_GPON_ONU_STATE),
	           airoha_gpon_read(xpon, AIROHA_GPON_MAC_BM_STOP),
	           airoha_gpon_read(xpon, AIROHA_GPON_PLOAMU_FIFO_STATUS),
	           airoha_gpon_read(xpon, AIROHA_GPON_PLOAMD_FIFO_STATUS),
	           airoha_gpon_read(xpon, AIROHA_GPON_EQD),
	           airoha_gpon_read(xpon, AIROHA_GPON_ACTIVATION_PARAM),
	           airoha_gpon_read(xpon, AIROHA_GPON_SN_ONU_INFO),
	           airoha_gpon_read(xpon, AIROHA_GPON_O3_O4_PLOAM_CTRL),
	           airoha_gpon_read(xpon, AIROHA_GPON_AES_KEY_SWITCH));
}

irqreturn_t airoha_xpon_gpon_phy_irq(struct airoha_xpon *xpon)
{
	u32 events, status, sync;

	status = airoha_pon_phy_read(xpon, AIROHA_XGPON_PHY_INT_STATUS);
	events = status & AIROHA_XGPON_PHY_INT_RX_MASK;
	if (!events)
		return IRQ_NONE;

	airoha_pon_phy_write(xpon, AIROHA_XGPON_PHY_INT_STATUS, events);
	if (READ_ONCE(xpon->stopping))
		return IRQ_HANDLED;

	/* SYNC_OK and LOF may coexist; the GTC state resolves the level. */
	if ((events &
	     (AIROHA_XGPON_PHY_INT_RX_SYNC_OK | AIROHA_XGPON_PHY_INT_RX_LOF)) ==
	    (AIROHA_XGPON_PHY_INT_RX_SYNC_OK | AIROHA_XGPON_PHY_INT_RX_LOF)) {
		sync = airoha_pon_phy_read(xpon,
		                           AIROHA_XGPON_PHY_DBG_RX_SYNC_ST);
		if (FIELD_GET(AIROHA_XGPON_PHY_RX_SYNC_MASK, sync) ==
		    AIROHA_XGPON_PHY_RX_SYNC_IN)
			events &= ~AIROHA_XGPON_PHY_INT_RX_LOF;
		else
			events &= ~AIROHA_XGPON_PHY_INT_RX_SYNC_OK;
	}

	atomic_or(events, &xpon->phy_events);
	xpon->stats.phy_irq_count++;
	if (events & AIROHA_XGPON_PHY_INT_RX_RDY)
		xpon->stats.phy_rx_ready_count++;
	if (events & AIROHA_XGPON_PHY_INT_RX_SYNC_OK)
		xpon->stats.phy_sync_count++;
	if (events & AIROHA_XGPON_PHY_INT_RX_LOS)
		xpon->stats.phy_los_count++;
	if (events & AIROHA_XGPON_PHY_INT_RX_LOF)
		xpon->stats.phy_lof_count++;

	if (events &
	    (AIROHA_XGPON_PHY_INT_RX_LOS | AIROHA_XGPON_PHY_INT_RX_RDY))
		mod_delayed_work(system_wq, &xpon->link_work, 0);
	else
		queue_delayed_work(system_wq, &xpon->link_work, 0);
	return IRQ_HANDLED;
}

irqreturn_t airoha_xpon_gpon_irq(struct airoha_xpon *xpon)
{
	u32 enabled, events, status;

	status = airoha_gpon_read(xpon, AIROHA_GPON_INT_STATUS);
	enabled = airoha_gpon_read(xpon, AIROHA_GPON_INT_ENABLE);
	events = status & enabled;
	if (!events)
		return IRQ_NONE;

	airoha_gpon_write(xpon, AIROHA_GPON_INT_STATUS, events);
	if (READ_ONCE(xpon->stopping))
		return IRQ_HANDLED;

	if (events & AIROHA_GPON_INT_SN_REQUEST) {
		xpon->stats.sn_request_count++;
		xpon->gpon.sn_request_pending = true;
	}
	if (events & AIROHA_GPON_INT_SN_SENT_O3)
		xpon->stats.sn_sent_count++;
	if (events & AIROHA_GPON_INT_RANGING_REQ)
		xpon->stats.ranging_request_count++;
	if (events & AIROHA_GPON_INT_SN_REQ_O5)
		xpon->stats.registration_sent_count++;

	if (events & AIROHA_GPON_INT_ERROR_MASK) {
		u32 hec1 = airoha_gpon_read(
			xpon, AIROHA_GPON_RX_GEM_HEC1_COUNTER);
		u32 hec2 = airoha_gpon_read(
			xpon, AIROHA_GPON_RX_GEM_HEC2_COUNTER);
		u32 hecuc = airoha_gpon_read(
			xpon, AIROHA_GPON_RX_GEM_HECUC_COUNTER);

		xpon->stats.mac_error_irq_count++;
		WRITE_ONCE(xpon->stats.latched_rx_error,
		           READ_ONCE(xpon->stats.latched_rx_error) |
		                   (events & AIROHA_GPON_INT_ERROR_MASK));
		dev_warn_ratelimited(
			xpon->dev,
			"GPON MAC error: int=0x%08x hec1=%u hec2=%u hecuc=%u\n",
			events & AIROHA_GPON_INT_ERROR_MASK, hec1, hec2, hecuc);
	}

	if (events & AIROHA_GPON_INT_PLOAMD_RECV)
		airoha_xpon_gpon_drain_ploamd(xpon);

	if (events & (AIROHA_GPON_INT_SN_REQUEST | AIROHA_GPON_INT_RANGING_REQ |
	              AIROHA_GPON_INT_EQD_DONE | AIROHA_GPON_INT_POPUP_O6 |
	              AIROHA_GPON_INT_SN_REQ_O5))
		mod_delayed_work(system_wq, &xpon->link_work, 0);

	if (atomic_read(&xpon->mac_restart_pending) ||
	    atomic_read(&xpon->data_path_retry_pending))
		mod_delayed_work(system_wq, &xpon->link_work, 0);

	return IRQ_HANDLED;
}

/* ------------------------------------------------------------------ */
/* Digital PON PHY and RX lifecycle                                   */
/* ------------------------------------------------------------------ */

static void airoha_xpon_gpon_hold_digital_rx_reset(struct airoha_xpon *xpon)
{
	u32 rx_ctrl;

	rx_ctrl = airoha_pon_phy_read(xpon, AIROHA_XGPON_PHY_RESET_CTRL);
	airoha_pon_phy_write(xpon, AIROHA_XGPON_PHY_RESET_CTRL,
	                     rx_ctrl & ~AIROHA_XGPON_PHY_RESET_MASK);
}

static int airoha_xpon_gpon_release_digital_rx_reset(struct airoha_xpon *xpon)
{
	u32 rx_ctrl;

	rx_ctrl = airoha_pon_phy_read(xpon, AIROHA_XGPON_PHY_RESET_CTRL);
	airoha_pon_phy_write(xpon, AIROHA_XGPON_PHY_RESET_CTRL,
	                     rx_ctrl | AIROHA_XGPON_PHY_RESET_RELEASED);
	usleep_range(1000, 1200);
	rx_ctrl = airoha_pon_phy_read(xpon, AIROHA_XGPON_PHY_RESET_CTRL);
	if ((rx_ctrl & AIROHA_XGPON_PHY_RESET_MASK) !=
	    AIROHA_XGPON_PHY_RESET_RELEASED)
		return -EIO;

	return 0;
}

static int airoha_xpon_gpon_enable_digital_rx(struct airoha_xpon *xpon)
{
	u32 rx_ctrl;

	airoha_pon_phy_write(
		xpon, AIROHA_XGPON_PHY_SFP_VLD_LEVEL,
		xpon->frontend_link.xgpon_sfp_valid_level);
	airoha_pon_phy_write(xpon, AIROHA_XGPON_PHY_INT_ENABLE, 0);
	airoha_pon_phy_write(xpon, AIROHA_XGPON_PHY_INT_STATUS,
	                     AIROHA_XGPON_PHY_INT_RX_MASK);
	airoha_pon_phy_write(xpon, AIROHA_XGPON_PHY_INT_ENABLE,
	                     AIROHA_XGPON_PHY_INT_RX_MASK);

	/* GPON uses RX mode 0; G.984.3 GTC delineation runs in the MAC. */
	rx_ctrl = airoha_pon_phy_read(xpon, AIROHA_XGPON_PHY_RX_SYNC_CTRL);
	airoha_pon_phy_write(
		xpon, AIROHA_XGPON_PHY_RX_SYNC_CTRL,
		(rx_ctrl & ~AIROHA_XGPON_PHY_RX_MODE_MASK) |
			FIELD_PREP(AIROHA_XGPON_PHY_RX_MODE_MASK,
		                   AIROHA_GPON_PHY_RX_MODE_GPON) |
			AIROHA_XGPON_PHY_RX_ENABLE);
	rx_ctrl = airoha_pon_phy_read(xpon, AIROHA_XGPON_PHY_RX_SYNC_CTRL);

	return (rx_ctrl &
	        (AIROHA_XGPON_PHY_RX_MODE_MASK | AIROHA_XGPON_PHY_RX_ENABLE)) ==
	                       (FIELD_PREP(AIROHA_XGPON_PHY_RX_MODE_MASK,
	                                   AIROHA_GPON_PHY_RX_MODE_GPON) |
	                        AIROHA_XGPON_PHY_RX_ENABLE) ?
	               0 :
	               -EIO;
}

int airoha_xpon_gpon_prepare(struct airoha_xpon *xpon)
{
	airoha_gpon_write(xpon, AIROHA_GPON_INT_ENABLE, 0);
	airoha_gpon_update_bits(xpon, AIROHA_GPON_MAC_BM_STOP,
	                        AIROHA_GPON_MBI_MPI_STOP_MASK,
	                        AIROHA_GPON_MBI_MPI_STOP_MASK);
	airoha_gpon_update_bits(xpon, AIROHA_GPON_MAC_SET,
	                        AIROHA_GPON_MAC_SET_RESET, 0);
	airoha_pon_phy_write(
		xpon, AIROHA_XGPON_PHY_SFP_VLD_LEVEL,
		xpon->frontend_link.xgpon_sfp_valid_level);
	airoha_pon_phy_write(xpon, AIROHA_XGPON_PHY_INT_ENABLE, 0);
	airoha_pon_phy_write(xpon, AIROHA_XGPON_PHY_INT_STATUS,
	                     AIROHA_XGPON_PHY_INT_RX_MASK);
	xpon->gpon.hw_auto_ploam = false;
	xpon->onu_id = AIROHA_GPON_BROADCAST_ID;
	xpon->lifecycle = AIROHA_XPON_WAIT_OPTICAL_SIGNAL;

	return 0;
}

int airoha_xpon_gpon_start_rx(struct airoha_xpon *xpon)
{
	u32 onu_id;
	int ret;

	ret = airoha_pcs_pon_config_rx(
		xpon->pcs, AIROHA_PCS_PON_MODE_GPON,
		xpon->frontend_link.pma_xpon_setting0,
		xpon->frontend_link.pma_xpon_setting1);
	if (ret)
		return ret;
	xpon->pcs_profile = AIROHA_PCS_PON_MODE_GPON;
	xpon->pcs_profile_valid = true;
	xpon->lifecycle = AIROHA_XPON_PMA_CONFIGURED;

	airoha_xpon_gpon_hold_digital_rx_reset(xpon);
	usleep_range(1000, 1200);
	ret = airoha_xpon_gpon_release_digital_rx_reset(xpon);
	if (ret)
		return ret;
	ret = airoha_xpon_gpon_enable_digital_rx(xpon);
	if (ret)
		return ret;

	xpon->lifecycle = AIROHA_XPON_WAIT_LINE_SYNC;
	xpon->rx_active = true;
	xpon->stats.rx_start_count++;
	xpon->no_sync_since = jiffies;

	onu_id = airoha_gpon_read(xpon, AIROHA_GPON_ONU_ID);
	dev_info(xpon->dev,
	         "GPON RX started, irq=%d, ONU-ID=%u (%s), MAC O%u\n",
	         xpon->mac_irq,
	         FIELD_GET(AIROHA_GPON_ONU_ID_MASK, onu_id),
	         onu_id & AIROHA_GPON_ONU_ID_VALID ? "valid" : "invalid",
	         xpon->onu_state);
	return 0;
}

static int airoha_xpon_gpon_start_control(struct airoha_xpon *xpon)
{
	u32 value;

	if (READ_ONCE(xpon->stopping))
		return -ESHUTDOWN;

	airoha_gpon_write(xpon, AIROHA_GPON_INT_ENABLE, 0);

	/* Pulse the MAC reset before publishing serial number and O2. */
	value = airoha_gpon_read(xpon, AIROHA_GPON_MAC_SET);
	airoha_gpon_write(xpon, AIROHA_GPON_MAC_SET,
	                  value & ~AIROHA_GPON_MAC_SET_RESET);
	udelay(1);
	airoha_gpon_write(xpon, AIROHA_GPON_MAC_SET,
	                  value | AIROHA_GPON_MAC_SET_RESET);

	airoha_xpon_gpon_release_mac_interfaces(xpon);
	airoha_gpon_update_bits(xpon, AIROHA_GPON_GLOBAL_CONFIG,
	                        AIROHA_GPON_GLOBAL_ACTIVE, 0);
	airoha_gpon_write(xpon, AIROHA_GPON_EQD, 0);
	airoha_xpon_gpon_clear_assignment(xpon);
	airoha_xpon_gpon_program_identity(xpon);

	/* Hardware answers SN requests and emits the O3/O4 upstream PLOAM. */
	airoha_gpon_update_bits(xpon, AIROHA_GPON_SN_ONU_INFO,
	                        AIROHA_GPON_SN_ONU_AUTO,
	                        AIROHA_GPON_SN_ONU_AUTO);
	airoha_gpon_update_bits(xpon, AIROHA_GPON_O3_O4_PLOAM_CTRL,
	                        AIROHA_GPON_O3O4_AUTO,
	                        AIROHA_GPON_O3O4_AUTO);
	xpon->gpon.hw_auto_ploam = true;

	airoha_gpon_update_bits(xpon, AIROHA_GPON_ACTIVATION_PARAM,
	                        GENMASK(15, 0),
	                        xpon->gpon.response_time);
	xpon->gpon.ploamd_count = 0;
	xpon->gpon.ploamu_count = 0;
	xpon->gpon.ploamd_rejected = 0;
	xpon->gpon.registration_count = 0;
	xpon->gpon.deactivate_count = 0;

	airoha_xpon_set_onu_state(xpon, AIROHA_GPON_O2);
	airoha_xpon_gpon_counters_start(xpon);

	/* Publish MAC readiness before interrupts can observe it. */
	xpon->mac_initialized = true;
	xpon->lifecycle = AIROHA_XPON_PROTOCOL_ACTIVATING;
	xpon->burst_profile_programmed = true;

	/* Clear bootloader state, then enable activation events. */
	airoha_gpon_write(xpon, AIROHA_GPON_INT_STATUS, U32_MAX);
	airoha_gpon_write(xpon, AIROHA_GPON_INT_ENABLE,
	                  AIROHA_GPON_INT_ACTIVATION_MASK |
	                          AIROHA_GPON_INT_ERROR_MASK);
	xpon->xgpon_irq_enabled = true;

	airoha_xpon_gpon_try_arm_upstream(xpon);

	dev_info(
		xpon->dev,
		"GPON MAC in O2; SN=%s, hardware O3/O4 PLOAM %s\n",
		xpon->identity.active_identity.serial_configured ? "configured" :
		                                                    "missing",
		xpon->gpon.hw_auto_ploam ? "armed" : "disabled");
	return 0;
}

void airoha_xpon_gpon_stop_rx(struct airoha_xpon *xpon)
{
	u32 rx_ctrl;
	int ret;

	if (xpon->xgpon_irq_enabled) {
		airoha_gpon_write(xpon, AIROHA_GPON_INT_ENABLE, 0);
		xpon->xgpon_irq_enabled = false;
		synchronize_irq(xpon->mac_irq);
	}

	airoha_xpon_gpon_counters_update(xpon);
	ret = airoha_pcs_pon_stop_rx(xpon->pcs);
	if (ret)
		dev_warn_ratelimited(xpon->dev, "GPON PMA PLUG_OUT failed: %d\n",
		                     ret);
	rx_ctrl = airoha_pon_phy_read(xpon, AIROHA_XGPON_PHY_RX_SYNC_CTRL);
	airoha_pon_phy_write(xpon, AIROHA_XGPON_PHY_RX_SYNC_CTRL,
	                     rx_ctrl & ~AIROHA_XGPON_PHY_RX_ENABLE);
	if (xpon->mac_initialized)
		airoha_xpon_gpon_stop_mac_interfaces(xpon, "rx-deactivate");
	airoha_gpon_update_bits(xpon, AIROHA_GPON_MAC_SET,
	                        AIROHA_GPON_MAC_SET_RESET, 0);
	airoha_xpon_gpon_clear_assignment(xpon);
	xpon->onu_state = AIROHA_GPON_O1;
	xpon->mac_initialized = false;
	xpon->burst_profile_programmed = false;
	xpon->rx_active = false;
	xpon->lifecycle = AIROHA_XPON_WAIT_OPTICAL_SIGNAL;
}

void airoha_xpon_gpon_restart_mac(struct airoha_xpon *xpon,
                                  const char *reason)
{
	airoha_xpon_gpon_counters_update(xpon);
	airoha_gpon_write(xpon, AIROHA_GPON_INT_ENABLE, 0);
	xpon->xgpon_irq_enabled = false;
	synchronize_irq(xpon->mac_irq);
	if (xpon->mac_initialized)
		airoha_xpon_gpon_stop_mac_interfaces(xpon, reason);
	airoha_gpon_update_bits(xpon, AIROHA_GPON_MAC_SET,
	                        AIROHA_GPON_MAC_SET_RESET, 0);
	airoha_xpon_gpon_clear_assignment(xpon);
	airoha_xpon_set_onu_state(xpon, AIROHA_GPON_O1);
	xpon->mac_initialized = false;
	xpon->burst_profile_programmed = false;
	xpon->lifecycle = AIROHA_XPON_WAIT_LINE_SYNC;

	dev_info(xpon->dev, "GPON MAC epoch reset (%s); PHY RX retained\n",
	         reason);
}

/* ------------------------------------------------------------------ */
/* Counters                                                           */
/* ------------------------------------------------------------------ */

static const u32 airoha_xpon_gpon_counter_registers[AIROHA_XPON_MIB_COUNT] = {
	[AIROHA_XPON_MIB_XGTC_RX] = AIROHA_GPON_RX_GTC_COUNTER,
	[AIROHA_XPON_MIB_BURSTS_TX] = AIROHA_GPON_TX_BST_COUNTER,
	[AIROHA_XPON_MIB_PLOAMD_RX] = 0,
	[AIROHA_XPON_MIB_PLOAMU_TX] = 0,
	[AIROHA_XPON_MIB_XGEM_RX] = AIROHA_GPON_RX_GEM_COUNTER,
	[AIROHA_XPON_MIB_XGEM_TX] = AIROHA_GPON_TX_GEM_COUNTER,
};

void airoha_xpon_gpon_counters_start(struct airoha_xpon *xpon)
{
	unsigned int i;

	lockdep_assert_held(&xpon->state_lock);
	for (i = 0; i < ARRAY_SIZE(airoha_xpon_gpon_counter_registers); i++) {
		u32 reg = airoha_xpon_gpon_counter_registers[i];

		xpon->stats.mib_last[i] = reg ? airoha_gpon_read(xpon, reg) : 0;
	}
}

void airoha_xpon_gpon_counters_update(struct airoha_xpon *xpon)
{
	unsigned int i;

	lockdep_assert_held(&xpon->state_lock);
	if (!xpon->rx_active || !xpon->mac_initialized)
		return;

	for (i = 0; i < ARRAY_SIZE(airoha_xpon_gpon_counter_registers); i++) {
		u32 reg = airoha_xpon_gpon_counter_registers[i];
		u32 value;

		if (!reg)
			continue;
		value = airoha_gpon_read(xpon, reg);
		xpon->stats.mib_total[i] +=
			(u32)(value - xpon->stats.mib_last[i]);
		xpon->stats.mib_last[i] = value;
	}
}

/* ------------------------------------------------------------------ */
/* Link state machine                                                 */
/* ------------------------------------------------------------------ */

static void airoha_xpon_gpon_recover_no_sync(struct airoha_xpon *xpon,
                                             unsigned long *delay)
{
	unsigned long deadline;
	bool full_reinit;
	int ret;

	if (!xpon->no_sync_since)
		xpon->no_sync_since = jiffies;
	deadline = xpon->no_sync_since +
	           msecs_to_jiffies(AIROHA_XPON_NO_SYNC_RECOVERY_MS);
	if (time_before(jiffies, deadline)) {
		if (time_before(deadline, jiffies + *delay))
			*delay = deadline - jiffies;
		return;
	}

	xpon->stats.no_ready_recovery_count++;
	full_reinit = (xpon->stats.no_ready_recovery_count + 3) %
	                      AIROHA_XPON_FULL_REINIT_PERIOD ==
	              0;
	airoha_xpon_gpon_stop_rx(xpon);
	if (full_reinit) {
		airoha_xpon_gpon_hold_digital_rx_reset(xpon);
		xpon->pcs_profile_valid = false;
		xpon->stats.full_reinit_count++;
		dev_warn_ratelimited(
			xpon->dev,
			"optical signal present without GPON GTC sync; running full PON PHY reinitialization (recovery %u)\n",
			xpon->stats.no_ready_recovery_count);
	} else {
		dev_warn_ratelimited(
			xpon->dev,
			"optical signal present without GPON GTC sync; running short PMA recovery (recovery %u)\n",
			xpon->stats.no_ready_recovery_count);
	}

	ret = airoha_xpon_gpon_start_rx(xpon);
	if (ret) {
		xpon->last_start_error = ret;
		xpon->lifecycle = AIROHA_XPON_ERROR;
		*delay = msecs_to_jiffies(AIROHA_XPON_RETRAIN_RETRY_MS);
	} else {
		xpon->last_start_error = 0;
	}
}

void airoha_xpon_gpon_advance(struct airoha_xpon *xpon, u32 phy_events,
                              unsigned long *delay)
{
	u32 sync = airoha_pon_phy_read(xpon, AIROHA_XGPON_PHY_DBG_RX_SYNC_ST);
	u32 sync_state = FIELD_GET(AIROHA_XGPON_PHY_RX_SYNC_MASK, sync);
	int ret;

	if (atomic_xchg(&xpon->mac_restart_pending, 0) && xpon->mac_initialized)
		airoha_xpon_gpon_restart_mac(xpon, "OLT Deactivate");
	if (atomic_xchg(&xpon->data_path_retry_pending, 0))
		airoha_xpon_retry_data_paths(xpon);

	if ((phy_events & AIROHA_XGPON_PHY_INT_RX_RDY) && xpon->rx_active &&
	    !xpon->mac_initialized)
		airoha_xpon_gpon_stop_rx(xpon);

	if (!xpon->rx_active) {
		ret = airoha_xpon_gpon_start_rx(xpon);
		if (ret) {
			xpon->last_start_error = ret;
			xpon->lifecycle = AIROHA_XPON_ERROR;
			*delay = msecs_to_jiffies(AIROHA_XPON_RETRAIN_RETRY_MS);
			dev_err_ratelimited(
				xpon->dev,
				"failed to start GPON RX with optical signal present: %d; retrying\n",
				ret);
		} else {
			xpon->last_start_error = 0;
		}
		return;
	}

	if (sync_state == AIROHA_XGPON_PHY_RX_SYNC_IN) {
		xpon->no_sync_since = 0;
		xpon->stats.no_ready_recovery_count = 0;
		if (!xpon->mac_initialized) {
			ret = airoha_xpon_gpon_start_control(xpon);
			if (ret) {
				xpon->last_start_error = ret;
				xpon->lifecycle = AIROHA_XPON_ERROR;
				*delay = msecs_to_jiffies(
					AIROHA_XPON_RETRAIN_RETRY_MS);
				return;
			}
		}
		ret = airoha_xpon_gpon_try_arm_upstream(xpon);
		if (ret)
			dev_warn_ratelimited(
				xpon->dev,
				"failed to open GPON upstream gate: %d\n", ret);

		/* The hardware sends SN_ONU; software only advances O2 -> O3. */
		if (xpon->gpon.sn_request_pending) {
			xpon->gpon.sn_request_pending = false;
			if (xpon->onu_state == AIROHA_GPON_O2)
				airoha_xpon_set_onu_state(xpon,
				                          AIROHA_GPON_O3);
		}

		/* Popup puts the ONU in O6 briefly; return to O5 once the OLT quiets. */
		if (xpon->onu_state == AIROHA_GPON_O6 &&
		    time_after(jiffies,
		               xpon->gpon.o6_since +
		                       msecs_to_jiffies(AIROHA_GPON_O6_RECOVERY_MS)))
			airoha_xpon_set_onu_state(xpon, AIROHA_GPON_O5);
		return;
	}

	if (xpon->mac_initialized) {
		unsigned long deadline;

		if (!xpon->no_sync_since)
			xpon->no_sync_since = jiffies;
		deadline = xpon->no_sync_since +
		           msecs_to_jiffies(AIROHA_XPON_SYNC_LOSS_CONFIRM_MS);
		if (time_before(jiffies, deadline)) {
			if (time_before(deadline, jiffies + *delay))
				*delay = deadline - jiffies;
			return;
		}
		dev_warn_ratelimited(
			xpon->dev,
			"GPON GTC sync lost; resetting MAC epoch while retaining PHY RX\n");
		airoha_xpon_gpon_restart_mac(xpon, "PHY LOF");
		*delay = msecs_to_jiffies(AIROHA_XPON_LINK_POLL_MS);
		return;
	}

	airoha_xpon_gpon_recover_no_sync(xpon, delay);
}
