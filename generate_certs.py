#!/usr/bin/env python3
"""
设备证书生成脚本
用于生成测试用的CA证书和设备证书
"""

import os
import ipaddress
import json
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from datetime import datetime, timedelta

# 创建输出目录
os.makedirs("certs", exist_ok=True)
os.makedirs("certs/ca", exist_ok=True)
os.makedirs("certs/devices", exist_ok=True)
os.makedirs("certs/server", exist_ok=True)

def generate_private_key(key_size=2048):
    """生成私钥"""
    return rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
    )

def save_private_key(key, path, password=None):
    """保存私钥到文件"""
    encryption = serialization.NoEncryption()
    if password:
        encryption = serialization.BestAvailableEncryption(password.encode())
    
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption
    )
    
    with open(path, 'wb') as f:
        f.write(pem)

def save_certificate(cert, path):
    """保存证书到文件"""
    pem = cert.public_bytes(serialization.Encoding.PEM)
    with open(path, 'wb') as f:
        f.write(pem)

def create_ca_certificate():
    """创建CA证书"""
    print("正在生成CA证书...")
    
    # 生成CA私钥
    ca_key = generate_private_key()
    
    # CA证书信息
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "CN"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Beijing"),
        x509.NameAttribute(NameOID.LOCALITY_NAME, "Beijing"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test CA"),
        x509.NameAttribute(NameOID.COMMON_NAME, "Test CA Root"),
    ])
    
    # 创建CA证书
    ca_cert = x509.CertificateBuilder().subject_name(
        subject
    ).issuer_name(
        issuer
    ).public_key(
        ca_key.public_key()
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        datetime.utcnow()
    ).not_valid_after(
        datetime.utcnow() + timedelta(days=3650)  # 10年有效期
    ).add_extension(
        x509.BasicConstraints(ca=True, path_length=None),
        critical=True,
    ).add_extension(
        x509.KeyUsage(
            key_cert_sign=True,
            crl_sign=True,
            digital_signature=True,
            key_encipherment=False,
            content_commitment=False,
            data_encipherment=False,
            key_agreement=False,
            encipher_only=False,
            decipher_only=False,
        ),
        critical=True,
    ).sign(ca_key, hashes.SHA256())
    
    # 保存CA证书和私钥
    save_certificate(ca_cert, "certs/ca/ca.crt")
    save_private_key(ca_key, "certs/ca/ca.key")
    
    print("✓ CA证书已生成: certs/ca/ca.crt")
    print("✓ CA私钥已生成: certs/ca/ca.key")
    
    return ca_cert, ca_key

def create_device_certificate(device_id, ca_cert, ca_key, ip_addresses=None, dns_names=None):
    """创建设备证书"""
    print(f"正在生成设备证书: {device_id}...")
    
    # 生成设备私钥
    device_key = generate_private_key()
    
    # 设备证书信息
    subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "CN"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Beijing"),
        x509.NameAttribute(NameOID.LOCALITY_NAME, "Beijing"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test Devices"),
        x509.NameAttribute(NameOID.COMMON_NAME, device_id),
    ])
    
    # 构建证书
    builder = x509.CertificateBuilder().subject_name(
        subject
    ).issuer_name(
        ca_cert.subject
    ).public_key(
        device_key.public_key()
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        datetime.utcnow()
    ).not_valid_after(
        datetime.utcnow() + timedelta(days=365)  # 1年有效期
    ).add_extension(
        x509.BasicConstraints(ca=False, path_length=None),
        critical=True,
    ).add_extension(
        x509.KeyUsage(
            key_cert_sign=False,
            crl_sign=False,
            digital_signature=True,
            key_encipherment=True,
            content_commitment=False,
            data_encipherment=True,
            key_agreement=False,
            encipher_only=False,
            decipher_only=False,
        ),
        critical=True,
    ).add_extension(
        x509.ExtendedKeyUsage([
            x509.ExtendedKeyUsageOID.SERVER_AUTH,
            x509.ExtendedKeyUsageOID.CLIENT_AUTH,
        ]),
        critical=True,
    )
    
    # 添加SAN扩展（Subject Alternative Names）
    san_list = []
    if ip_addresses:
        for ip in ip_addresses:
            san_list.append(x509.IPAddress(ip))
    if dns_names:
        for dns in dns_names:
            san_list.append(x509.DNSName(dns))
    
    if san_list:
        builder = builder.add_extension(
            x509.SubjectAlternativeName(san_list),
            critical=False,
        )
    
    device_cert = builder.sign(ca_key, hashes.SHA256())
    
    # 保存设备证书和私钥
    device_dir = f"certs/devices/{device_id}"
    os.makedirs(device_dir, exist_ok=True)
    
    save_certificate(device_cert, f"{device_dir}/{device_id}.crt")
    save_private_key(device_key, f"{device_dir}/{device_id}.key")
    
    # 保存CA证书副本（方便使用）
    save_certificate(ca_cert, f"{device_dir}/ca.crt")
    
    print(f"✓ 设备证书已生成: {device_dir}/{device_id}.crt")
    print(f"✓ 设备私钥已生成: {device_dir}/{device_id}.key")
    
    return device_cert, device_key

def create_server_certificate(server_name, ca_cert, ca_key, ip_addresses=None, dns_names=None):
    """创建服务器证书"""
    print(f"正在生成服务器证书: {server_name}...")
    
    # 生成服务器私钥
    server_key = generate_private_key()
    
    # 服务器证书信息
    subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "CN"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Beijing"),
        x509.NameAttribute(NameOID.LOCALITY_NAME, "Beijing"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test Server"),
        x509.NameAttribute(NameOID.COMMON_NAME, server_name),
    ])
    
    # 构建证书
    builder = x509.CertificateBuilder().subject_name(
        subject
    ).issuer_name(
        ca_cert.subject
    ).public_key(
        server_key.public_key()
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        datetime.utcnow()
    ).not_valid_after(
        datetime.utcnow() + timedelta(days=365)  # 1年有效期
    ).add_extension(
        x509.BasicConstraints(ca=False, path_length=None),
        critical=True,
    ).add_extension(
        x509.KeyUsage(
            key_cert_sign=False,
            crl_sign=False,
            digital_signature=True,
            key_encipherment=True,
            content_commitment=False,
            data_encipherment=True,
            key_agreement=False,
            encipher_only=False,
            decipher_only=False,
        ),
        critical=True,
    ).add_extension(
        x509.ExtendedKeyUsage([
            x509.ExtendedKeyUsageOID.SERVER_AUTH,
        ]),
        critical=True,
    )
    
    # 添加SAN扩展（Subject Alternative Names）
    san_list = []
    if ip_addresses:
        for ip in ip_addresses:
            san_list.append(x509.IPAddress(ip))
    if dns_names:
        for dns in dns_names:
            san_list.append(x509.DNSName(dns))
    
    # 如果没有提供SAN，至少添加CN作为DNS名称
    if not san_list:
        san_list.append(x509.DNSName(server_name))
    
    builder = builder.add_extension(
        x509.SubjectAlternativeName(san_list),
        critical=False,
    )
    
    server_cert = builder.sign(ca_key, hashes.SHA256())
    
    # 保存服务器证书和私钥
    save_certificate(server_cert, f"certs/server/{server_name}.crt")
    save_private_key(server_key, f"certs/server/{server_name}.key")
    
    # 保存CA证书副本（方便使用）
    save_certificate(ca_cert, f"certs/server/ca.crt")
    
    print(f"✓ 服务器证书已生成: certs/server/{server_name}.crt")
    print(f"✓ 服务器私钥已生成: certs/server/{server_name}.key")
    
    return server_cert, server_key

def verify_device_certificate(device_cert_path, ca_cert_path):
    """
    验证设备证书是否由指定的CA签发
    
    原理：
    1. Device cert是用CA的私钥签名的
    2. CA证书包含CA的公钥
    3. 使用CA的公钥验证device cert的签名，可以确认device cert是否由该CA签发
    
    Args:
        device_cert_path: 设备证书路径
        ca_cert_path: CA证书路径
    
    Returns:
        bool: True表示验证通过，False表示验证失败
    """
    try:
        # 加载CA证书（包含CA的公钥）
        with open(ca_cert_path, 'rb') as f:
            ca_cert = x509.load_pem_x509_certificate(f.read())
        
        # 加载设备证书
        with open(device_cert_path, 'rb') as f:
            device_cert = x509.load_pem_x509_certificate(f.read())
        
        # 验证Issuer是否匹配
        if device_cert.issuer != ca_cert.subject:
            print(f"⚠️  Issuer不匹配")
            print(f"  设备证书Issuer: {device_cert.issuer}")
            print(f"  CA证书Subject: {ca_cert.subject}")
            return False
        
        # 使用CA的公钥验证设备证书的签名
        # 这确认了设备证书确实是由该CA的私钥签发的
        ca_public_key = ca_cert.public_key()
        
        # 获取签名算法
        signature_algorithm = device_cert.signature_algorithm_oid
        hash_algorithm = device_cert.signature_hash_algorithm
        
        # 验证签名：使用CA的公钥验证设备证书的签名
        # 如果签名验证通过，说明设备证书确实是由CA的私钥签发的
        if isinstance(ca_public_key, rsa.RSAPublicKey):
            # RSA签名验证
            ca_public_key.verify(
                device_cert.signature,
                device_cert.tbs_certificate_bytes,
                padding.PKCS1v15(),
                hash_algorithm
            )
        else:
            # 其他算法（如ECDSA）的验证
            ca_public_key.verify(
                device_cert.signature,
                device_cert.tbs_certificate_bytes,
                hash_algorithm
            )
        
        print(f"✓ 证书验证成功: {device_cert_path}")
        print(f"  - 证书由CA签发: {ca_cert.subject}")
        print(f"  - 设备标识: {device_cert.subject}")
        print(f"  - 签名算法: {signature_algorithm._name}")
        return True
        
    except Exception as e:
        print(f"✗ 证书验证失败: {device_cert_path}")
        print(f"  错误: {str(e)}")
        return False

def main():
    """主函数"""
    print("=" * 50)
    print("设备证书生成工具")
    print("=" * 50)
    print()
    
    # 创建CA证书
    ca_cert, ca_key = create_ca_certificate()
    print()
    
    # 创建服务器证书
    print("正在生成服务器证书...")
    print()
    create_server_certificate(
        "server",
        ca_cert,
        ca_key,
        ip_addresses=[ipaddress.ip_address("127.0.0.1"), ipaddress.ip_address("0.0.0.0")],
        dns_names=["localhost", "server.local", "*.local"]
    )
    print()
    
    # 创建测试设备证书
    devices = [
        {
            "device_id": "device-001",
            "ip_addresses": ["192.168.1.100"],
            "dns_names": ["device-001.local", "device-001.example.com"]
        },
        {
            "device_id": "device-002",
            "ip_addresses": ["192.168.1.101"],
            "dns_names": ["device-002.local", "device-002.example.com"]
        },
        {
            "device_id": "device-003",
            "ip_addresses": ["192.168.1.102", "10.0.0.50"],
            "dns_names": ["device-003.local"]
        },
        {
            "device_id": "gateway-001",
            "ip_addresses": ["192.168.1.1"],
            "dns_names": ["gateway.local", "router.local"]
        },
    ]
    
    print("正在生成设备证书...")
    print()
    
    device_info = []
    for device in devices:
        create_device_certificate(
            device["device_id"],
            ca_cert,
            ca_key,
            ip_addresses=[ipaddress.ip_address(ip) for ip in device.get("ip_addresses", [])],
            dns_names=device.get("dns_names", [])
        )
        device_info.append({
            "device_id": device["device_id"],
            "cert_path": f"certs/devices/{device['device_id']}/{device['device_id']}.crt",
            "key_path": f"certs/devices/{device['device_id']}/{device['device_id']}.key",
            "ca_cert_path": f"certs/devices/{device['device_id']}/ca.crt",
        })
        print()
    
    # 保存设备信息到JSON文件
    with open("certs/devices_info.json", "w", encoding="utf-8") as f:
        json.dump(device_info, f, indent=2, ensure_ascii=False)
    
    print("=" * 50)
    print("证书生成完成！")
    print("=" * 50)
    print()
    print("目录结构:")
    print("  certs/")
    print("    ca/")
    print("      ca.crt          - CA证书")
    print("      ca.key          - CA私钥")
    print("    server/")
    print("      server.crt      - 服务器证书")
    print("      server.key      - 服务器私钥")
    print("      ca.crt          - CA证书副本")
    print("    devices/")
    print("      device-001/     - 设备1证书")
    print("      device-002/     - 设备2证书")
    print("      device-003/     - 设备3证书")
    print("      gateway-001/    - 网关证书")
    print("    devices_info.json - 设备信息")
    print()
    
    # 演示证书验证
    print("=" * 50)
    print("证书验证演示")
    print("=" * 50)
    print()
    print("验证原理：")
    print("  1. Device cert是用CA的私钥签名的")
    print("  2. CA证书包含CA的公钥")
    print("  3. 使用CA的公钥验证device cert的签名")
    print("  4. 如果验证通过，说明device cert确实是由该CA签发的")
    print()
    
    # 验证第一个设备证书
    if device_info:
        first_device = device_info[0]
        verify_device_certificate(
            first_device["cert_path"],
            first_device["ca_cert_path"]
        )
    print()

if __name__ == "__main__":
    main()

