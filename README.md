# 设备证书生成工具

用于生成测试用的设备SSL/TLS证书。

## 功能特性

- 自动生成CA（证书颁发机构）证书
- 批量生成多个设备证书
- 支持IP地址和DNS名称的SAN扩展
- 证书有效期：CA证书10年，设备证书1年

## 安装依赖

```bash
pip install -r requirements.txt
```

## 使用方法

运行脚本生成证书：

```bash
python generate_certs.py
```

## 生成的证书结构

```
certs/
├── ca/
│   ├── ca.crt          # CA证书
│   └── ca.key          # CA私钥
├── devices/
│   ├── device-001/
│   │   ├── device-001.crt    # 设备证书
│   │   ├── device-001.key    # 设备私钥
│   │   └── ca.crt            # CA证书副本
│   ├── device-002/
│   ├── device-003/
│   └── gateway-001/
└── devices_info.json   # 设备信息列表
```

## 预生成的测试设备

- **device-001**: 192.168.1.100
- **device-002**: 192.168.1.101
- **device-003**: 192.168.1.102, 10.0.0.50
- **gateway-001**: 192.168.1.1

## 自定义设备

编辑 `generate_certs.py` 文件中的 `devices` 列表，添加或修改设备配置：

```python
devices = [
    {
        "device_id": "your-device-id",
        "ip_addresses": ["192.168.1.200"],
        "dns_names": ["your-device.local"]
    },
]
```

## 证书验证

可以使用OpenSSL验证证书：

```bash
# 验证设备证书
openssl x509 -in certs/devices/device-001/device-001.crt -text -noout

# 验证证书链
openssl verify -CAfile certs/ca/ca.crt certs/devices/device-001/device-001.crt
```

## 注意事项

⚠️ **这些证书仅用于测试环境，不要在生产环境中使用！**


