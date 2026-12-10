# WIP Airoha PON kernel drivers

PON MAC and optical frontend drivers for Airoha AN7581/AN7583.

Airoha AN7581/AN7583 的 PON MAC 与光前端驱动。

Work in progress. APIs may change substantially.

开发中，API 可能发生大幅变更。

## Optical frontends / 光前端

| Device / 器件 | Driver / 驱动 |
| --- | --- |
| EN7572 | `airoha-en7572` |
| GN28L95 | `airoha-paged-bosa` |
| UX3363 | `airoha-paged-bosa` |

## Protocols / 协议

| Mode / 模式 | Status / 状态 |
| --- | --- |
| GPON | 🧪 |
| XG-PON | ✅️ |
| XGS-PON | ❓ |
| EPON 1G/1G | ❌ |
| 10G-EPON 10G/1G | ✅️ |
| 10G-EPON 10G/10G | ❓ |

- ✅ tested / 已测试
- 🧪 implemented, awaiting hardware validation / 已实现，待硬件验证
- ❓ untested / 未测试
- ❌ not yet implemented due to the lack of compatible devices / 我没有找到兼容设备，暂未实现

GPON uses the separate `gpon` MAC register window. Activation, PLOAM,
T-CONT/GEM tables and AES key switching follow the AN7581 vendor register
layout recovered from the stock `xpon.ko`; EN7572 and compatible optical
frontends already advertise GPON mode.

GPON 使用独立的 `gpon` MAC 寄存器窗口。激活、PLOAM、T-CONT/GEM 表以及
AES 密钥切换均按照从原厂 `xpon.ko` 恢复出的 AN7581 寄存器布局实现；
EN7572 等光前端已经声明支持 GPON 模式。
