# multipath-transport

**面向多设备集群的零依赖 Node.js 基础构件：稳定设备指纹、公网探活、按速度加权配比的多路分片传输。**

[![verify](https://github.com/chenkekun/multipath-transport/actions/workflows/verify.yml/badge.svg)](https://github.com/chenkekun/multipath-transport/actions/workflows/verify.yml)
![node](https://img.shields.io/badge/node-18%2B-green)
![deps](https://img.shields.io/badge/dependencies-zero-green)
![license](https://img.shields.io/badge/license-Research-blue)
[![status](https://img.shields.io/badge/status-CI%20passing-2ea44f)](docs/status.md)

[English](README.md) | **简体中文**

零外部依赖——纯函数、输入全部可注入，用 `node --test` 验证。三个模块共 96 项断言。

```bash
node fingerprint.test.mjs   # 33 项断言
node multipath.test.mjs     # 35 项断言
node wan-probe.test.mjs     # 28 项断言
```

## 亮点

- **稳定身份**——指纹从分层的硬件锚点推导并一次性落盘；重启、网卡热插拔、换网段都保持同一身份。
- **公网感知的存活判断**——探测公网地址可刷新在线状态，同时不会把可达性与存在性混为一谈。
- **按速度加权的多路传输**——分片按实测链路速度分配；慢链路保留一份负载而不是被丢弃。
- **容错重组**——按分片重试、乱序到达、去重，以及链路断开时的孤儿分片接管。
- **天然可测**——每个函数都接受注入输入，整套测试在内存中运行。

## 模块

### `fingerprint.mjs` —— 稳定设备身份

节点的身份不应该是一个启动参数。本模块从硬件锚点推导指纹，按可靠度分层：

| 层 | 锚点 | 说明 |
|---|---|---|
| A1 | 全局管理（厂商烧录）物理网卡 MAC 集合 | 首选 |
| A2 | 本地管理（随机化）MAC 集合 | Android / 隐私 MAC |
| B | machine-id / product_uuid | 无可用 MAC 时 |
| C | hostname + platform + arch | 最后兜底 |

- MAC 以**排序集合**收集，而不是单个 MAC——多网卡主机不会因为当前启用的接口不同而漂移。
- 指纹一旦算出就**落盘为准**（除非显式 reset），因此重启、网卡热插拔、换网段都不会改变身份。
- 虚拟接口（docker/veth/bridge/tun 等）会被分类剔除。
- `dedupeByFingerprint` / `reconcileDevices` 合并幽灵记录：同一硬件以多个 node id 出现时收敛为一条，同时考虑存活 TTL、子网与公网地址。

### `wan-probe.mjs` —— 通过公网地址探活

两个节点处于不同局域网时，UDP 广播心跳和直连 HTTP 都不通。本模块定期 `GET <wanUrl>/state`：

- 成功 → 刷新 `lastSeen`、置 `online`、`link='wan'`，并学习对端的节点列表；
- 失败 → 只记录 `wanReach=false`，**绝不**仅因公网探活失败就把节点判离线（局域网可能还通）；
- 只读：只发 GET；出错时保留旧值，不编造数据；
- 辅助函数：不可路由的局域网地址判断、带 TTL 的在线判定、首选链路选择。

### `multipath.mjs` —— 按实测速度跨链路分片

慢链路**不**丢弃——只是分得更少。

- 链路池中每条链路都可并行使用；每条链路用 EWMA 记录 RTT/吞吐，得出权重。
- 超过阈值的负载会被切成带 `{ transferId, seq, total }` 的分片；分片按权重分配（速度 12 对速度 1 → 13 片里 12 对 1）。
- 接收端 `Reassembler` 处理乱序到达、去重，以及按分片的超时重传（只重传缺失的那一片，绝不整包重传）。
- 某条链路断开时，它未完成的分片由存活链路接管（`reassignOrphans`）；只有所有链路都不可用时传输才失败——并报告缺失的序号。
- 小消息不分片，直接走最快链路。

## 设计说明

所有函数都接受可注入的输入（`ifaces`、`machineId`、`now`、`send` 等），因此测试在内存中运行，不碰宿主机也不打网络。常量（分片阈值/大小/超时、TTL、EWMA alpha）在各模块顶部导出并注释说明。

## 快速开始

```js
import { makeLink, sendMultipath } from './multipath.mjs';

const links = [
  makeLink({ name: 'lan', kind: 'lan', send: (buf, meta) => sendLan(buf, meta) }),
  makeLink({ name: 'wan', kind: 'wan', send: (buf, meta) => sendWan(buf, meta) }),
];
const result = await sendMultipath({ payload: buffer, links });
```

## 状态

自包含的基础构件。每个模块都可独立测试，面向宿主应用的传输层接入。

## 引用

```bibtex
@software{chen2026multipath,
  author  = {Chen, Kekun},
  title   = {multipath-transport: Device Fingerprints, WAN Probing and Multipath Fragment Transport},
  year    = {2026},
  version = {0.4.0},
  url     = {https://github.com/chenkekun/multipath-transport}
}
```

## 许可证

采用 Chen Kekun 研究许可——可自由用于研究、评估与学习；商业使用与再分发需获得许可。详见 [LICENSE](LICENSE)。
