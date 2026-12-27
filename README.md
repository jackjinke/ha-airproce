# ha-airproce

AirProce（艾泊斯）空气净化器与新风系统 Home Assistant 自定义集成，支持**云端控制**与**本地控制（有人模块 Socket B）**。

> **最低版本要求**：Home Assistant `2026.10.0+`。从旧版 `0.1.3`（配置版本 1）升级会迁移云端配置并保留原有设备/实体 ID、自定义名称与区域、禁用状态及 `Manual`/`Smart`/`Sleep` 预设自动化；若原有云端令牌已失效，升级后需在 Home Assistant 中完成**重新认证**。

## 安装

1. 打开 HACS -> 右上角菜单 -> **自定义存储库 (Custom repositories)**。
2. 仓库地址填入 `https://github.com/jackjinke/ha-airproce`，类别选择 **Integration** 并添加。
3. 在 HACS 中搜索并安装 **AirProce air purifiers**（或点击[此链接](https://my.home-assistant.io/redirect/hacs_repository/?owner=jackjinke&repository=ha-airproce)）。
4. 重启 Home Assistant。
5. 前往 **设置 -> 设备与服务 -> 添加集成**，搜索 **AirProce** 完成配置。

## 连接模式与功能对比

| 模式 | 连接与登录方式 | 支持功能 |
| --- | --- | --- |
| **云端控制** | 账号密码、手机短信或邮箱验证码登录 | 自动同步名下全部设备；支持风速与预设模式、温湿度/PM2.5/PM10/VOC/甲醛/CO₂ 传感器、滤网寿命与重置，以及 AC/CV/S 系列专属控制（辅热、新风比例、UV、提示音、Turbo、灯光、睡眠风量、香氛等） |
| **本地控制** | 净化器内置有人模块 `Socket B` 局域网直连 | 6 档风速、手动/智能/睡眠模式，以及温度、湿度、PM2.5、VOC 四项传感器 |

## 本地控制配置说明

- **自动配置与发现**：向导在所有已启用的 Home Assistant IPv4 网卡上主动执行 UDP 广播与子网 ARP/PTR 扫描（跳过未启用网卡），无需依赖 DHCP 事件即可发现不响应 UDP 广播的 `USR-C210`，并可将 **Socket B** 自动配置为 `TCP Client` 回连对应网段的 `<HA局域网IP>:<监听端口>`（默认 `9001`），同时保留原有 **Socket A** 与串口参数以兼容官方 App（新建本地配置默认以所选型号命名，已保存的设备名称保持不变）。若未自动填入候选地址，请手动输入净化器 IP（向导扫描与被动 DHCP 发现仅做只读预检，写入需用户提交确认；MAC 仅作设备唯一标识）。
- **自动写入条件与手动接入**：仅在启用**自动配置 Socket B** 时校验 `AI-*` 模块标识、兼容配置接口与原有 **Socket A** 官方云端主机名（`airproce.com` 及其子域名；MAC 仅作唯一标识，不做厂商拦截）；关闭自动配置则跳过全部模块后台校验与写入，待收到有效 TCP 状态帧后实体即变为可用。
- **网络与手动配置**：净化器须能访问 `<HA局域网IP>:<监听端口>`（Docker 建议 `--net=host` 或映射端口并填宿主机 IP；**切勿将净化器后台或监听端口暴露公网**）。若固件不支持自动写入或需手动接入，请关闭**自动配置 Socket B**，并自行在 `http://<净化器IP>` 将 **Socket B** 设为 `TCP Client` 后重启模块（保留 **Socket A** 与串口参数，**切勿恢复出厂设置**）。

## 硬件兼容性与验证范围

- 本地串口协议基于 `AI-300` / `AI-600` 适配；已在 `AI-600`（`USR-C210` 模块）实机上验证向导局域网发现、**Socket B** 自动配置与本地状态读取，并在 Home Assistant `2026.10.4` 下通过本地回环云端协议模拟节点完成 `0.1.3 -> 0.2.0`（`AI-600` / `CV-300`）升级迁移、重载保留与失效令牌重新认证验证。
- 被动 DHCP 发现通知、实机控制指令下发、其他内置模块型号、`AI-700`/`AC` 系列本地协议兼容性，以及真实 AirProce 云端账号登录尚未在实机或现网环境中验证。

## 测试

```bash
pytest tests/ -v
```

## 免责声明

本项目为独立的非官方开源集成，与 AirProce（艾泊斯）无任何关联、授权、背书或官方支持关系；文中提及的品牌名称与商标均归其各自权利人所有。云端控制依赖非公开接口，可能因官方协议变更而失效；本地控制涉及读取或修改净化器内置有人模块（`USR-C210`）的 `Socket B` 网络配置，请勿暴露公网或恢复出厂设置，使用本集成及修改模块配置所产生的风险由使用者自行承担。

## 致谢与许可

- 本地串口协议参考自 [Griddz/home-assistant-airproce-bridge](https://github.com/Griddz/home-assistant-airproce-bridge)（Copyright (c) 2026 Griddz, MIT License）。