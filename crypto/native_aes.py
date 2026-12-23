#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
原生AES算法实现
完整的AES-128/192/256实现，包括所有轮函数
"""

import struct
from typing import List, Union


class NativeAES:
    """原生AES算法实现"""
    
    # AES S-box
    SBOX = [
        0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
        0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
        0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
        0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
        0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
        0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
        0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
        0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
        0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
        0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
        0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
        0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
        0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
        0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
        0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
        0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
    ]
    
    # AES 逆S-box
    INV_SBOX = [
        0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
        0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
        0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
        0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
        0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
        0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
        0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
        0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
        0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
        0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
        0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
        0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
        0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
        0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
        0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
        0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d
    ]
    
    # Rcon常量
    RCON = [
        0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d, 0x9a, 0x2f
    ]
    
    def __init__(self, key: bytes):
        """
        初始化AES
        
        Args:
            key: AES密钥 (16, 24, 或 32 bytes)
        """
        self.key_size = len(key)
        if self.key_size not in [16, 24, 32]:
            raise ValueError("Invalid key size. Must be 16, 24, or 32 bytes")
        
        self.key = key
        self.rounds = {16: 10, 24: 12, 32: 14}[self.key_size]
        self.round_keys = self._key_expansion()
    
    def _key_expansion(self) -> List[List[int]]:
        """密钥扩展"""
        key_words = []
        
        # 将密钥转换为32位字
        for i in range(0, self.key_size, 4):
            word = struct.unpack('>I', self.key[i:i+4])[0]
            key_words.append(word)
        
        # 扩展密钥
        for i in range(len(key_words), 4 * (self.rounds + 1)):
            temp = key_words[i - 1]
            
            if i % (self.key_size // 4) == 0:
                # RotWord
                temp = ((temp << 8) | (temp >> 24)) & 0xffffffff
                # SubWord
                temp = self._sub_word(temp)
                # XOR with Rcon
                temp ^= self.RCON[i // (self.key_size // 4) - 1] << 24
            elif self.key_size == 32 and i % 8 == 4:
                # 对于AES-256，额外的SubWord
                temp = self._sub_word(temp)
            
            key_words.append(key_words[i - (self.key_size // 4)] ^ temp)
        
        # 将扩展密钥转换为轮密钥
        round_keys = []
        for i in range(0, len(key_words), 4):
            round_key = []
            for j in range(4):
                word = key_words[i + j]
                round_key.extend([
                    (word >> 24) & 0xff,
                    (word >> 16) & 0xff,
                    (word >> 8) & 0xff,
                    word & 0xff
                ])
            round_keys.append(round_key)
        
        return round_keys
    
    def _sub_word(self, word: int) -> int:
        """对32位字进行S-box替换"""
        result = 0
        for i in range(4):
            byte_val = (word >> (8 * (3 - i))) & 0xff
            result |= self.SBOX[byte_val] << (8 * (3 - i))
        return result
    
    def _sub_bytes(self, state: List[List[int]]) -> None:
        """S-box替换"""
        for i in range(4):
            for j in range(4):
                state[i][j] = self.SBOX[state[i][j]]
    
    def _inv_sub_bytes(self, state: List[List[int]]) -> None:
        """逆S-box替换"""
        for i in range(4):
            for j in range(4):
                state[i][j] = self.INV_SBOX[state[i][j]]
    
    def _shift_rows(self, state: List[List[int]]) -> None:
        """行移位"""
        # 第0行不移位
        # 第1行左移1位
        state[1] = state[1][1:] + state[1][:1]
        # 第2行左移2位
        state[2] = state[2][2:] + state[2][:2]
        # 第3行左移3位
        state[3] = state[3][3:] + state[3][:3]
    
    def _inv_shift_rows(self, state: List[List[int]]) -> None:
        """逆行移位"""
        # 第0行不移位
        # 第1行右移1位
        state[1] = state[1][-1:] + state[1][:-1]
        # 第2行右移2位
        state[2] = state[2][-2:] + state[2][:-2]
        # 第3行右移3位
        state[3] = state[3][-3:] + state[3][:-3]
    
    def _gf_multiply(self, a: int, b: int) -> int:
        """GF(2^8)乘法"""
        result = 0
        for _ in range(8):
            if b & 1:
                result ^= a
            high_bit = a & 0x80
            a <<= 1
            if high_bit:
                a ^= 0x1b  # AES不可约多项式
            a &= 0xff
            b >>= 1
        return result
    
    def _mix_columns(self, state: List[List[int]]) -> None:
        """列混合"""
        for j in range(4):
            col = [state[i][j] for i in range(4)]
            state[0][j] = self._gf_multiply(0x02, col[0]) ^ self._gf_multiply(0x03, col[1]) ^ col[2] ^ col[3]
            state[1][j] = col[0] ^ self._gf_multiply(0x02, col[1]) ^ self._gf_multiply(0x03, col[2]) ^ col[3]
            state[2][j] = col[0] ^ col[1] ^ self._gf_multiply(0x02, col[2]) ^ self._gf_multiply(0x03, col[3])
            state[3][j] = self._gf_multiply(0x03, col[0]) ^ col[1] ^ col[2] ^ self._gf_multiply(0x02, col[3])
    
    def _inv_mix_columns(self, state: List[List[int]]) -> None:
        """逆列混合"""
        for j in range(4):
            col = [state[i][j] for i in range(4)]
            state[0][j] = self._gf_multiply(0x0e, col[0]) ^ self._gf_multiply(0x0b, col[1]) ^ self._gf_multiply(0x0d, col[2]) ^ self._gf_multiply(0x09, col[3])
            state[1][j] = self._gf_multiply(0x09, col[0]) ^ self._gf_multiply(0x0e, col[1]) ^ self._gf_multiply(0x0b, col[2]) ^ self._gf_multiply(0x0d, col[3])
            state[2][j] = self._gf_multiply(0x0d, col[0]) ^ self._gf_multiply(0x09, col[1]) ^ self._gf_multiply(0x0e, col[2]) ^ self._gf_multiply(0x0b, col[3])
            state[3][j] = self._gf_multiply(0x0b, col[0]) ^ self._gf_multiply(0x0d, col[1]) ^ self._gf_multiply(0x09, col[2]) ^ self._gf_multiply(0x0e, col[3])
    
    def _add_round_key(self, state: List[List[int]], round_key: List[int]) -> None:
        """轮密钥加"""
        for i in range(4):
            for j in range(4):
                state[i][j] ^= round_key[j * 4 + i]
    
    def _bytes_to_state(self, data: bytes) -> List[List[int]]:
        """将字节数组转换为状态矩阵"""
        state = [[0] * 4 for _ in range(4)]
        for i in range(4):
            for j in range(4):
                state[j][i] = data[i * 4 + j]
        return state
    
    def _state_to_bytes(self, state: List[List[int]]) -> bytes:
        """将状态矩阵转换为字节数组"""
        result = bytearray(16)
        for i in range(4):
            for j in range(4):
                result[i * 4 + j] = state[j][i]
        return bytes(result)
    
    def encrypt_block(self, plaintext_block: bytes) -> bytes:
        """加密单个块"""
        if len(plaintext_block) != 16:
            raise ValueError("Block must be 16 bytes")
        
        state = self._bytes_to_state(plaintext_block)
        
        # 初始轮密钥加
        self._add_round_key(state, self.round_keys[0])
        
        # 主轮
        for round_num in range(1, self.rounds):
            self._sub_bytes(state)
            self._shift_rows(state)
            self._mix_columns(state)
            self._add_round_key(state, self.round_keys[round_num])
        
        # 最后一轮（无列混合）
        self._sub_bytes(state)
        self._shift_rows(state)
        self._add_round_key(state, self.round_keys[self.rounds])
        
        return self._state_to_bytes(state)
    
    def decrypt_block(self, ciphertext_block: bytes) -> bytes:
        """解密单个块"""
        if len(ciphertext_block) != 16:
            raise ValueError("Block must be 16 bytes")
        
        state = self._bytes_to_state(ciphertext_block)
        
        # 初始轮密钥加
        self._add_round_key(state, self.round_keys[self.rounds])
        
        # 主轮（逆序）
        for round_num in range(self.rounds - 1, 0, -1):
            self._inv_shift_rows(state)
            self._inv_sub_bytes(state)
            self._add_round_key(state, self.round_keys[round_num])
            self._inv_mix_columns(state)
        
        # 最后一轮（无逆列混合）
        self._inv_shift_rows(state)
        self._inv_sub_bytes(state)
        self._add_round_key(state, self.round_keys[0])
        
        return self._state_to_bytes(state)
    
    def encrypt(self, plaintext: bytes) -> bytes:
        """加密数据（ECB模式，带PKCS7填充）"""
        # PKCS7填充
        pad_len = 16 - (len(plaintext) % 16)
        padded_data = plaintext + bytes([pad_len] * pad_len)
        
        # 分块加密
        ciphertext = bytearray()
        for i in range(0, len(padded_data), 16):
            block = padded_data[i:i+16]
            encrypted_block = self.encrypt_block(block)
            ciphertext.extend(encrypted_block)
        
        return bytes(ciphertext)
    
    def decrypt(self, ciphertext: bytes) -> bytes:
        """解密数据（ECB模式，自动去除PKCS7填充）"""
        if len(ciphertext) % 16 != 0:
            raise ValueError("Ciphertext length must be multiple of 16")
        
        # 分块解密
        plaintext = bytearray()
        for i in range(0, len(ciphertext), 16):
            block = ciphertext[i:i+16]
            decrypted_block = self.decrypt_block(block)
            plaintext.extend(decrypted_block)
        
        # 去除PKCS7填充
        pad_len = plaintext[-1]
        if pad_len > 16 or pad_len == 0:
            raise ValueError("Invalid padding")
        
        for i in range(pad_len):
            if plaintext[-(i+1)] != pad_len:
                raise ValueError("Invalid padding")
        
        return bytes(plaintext[:-pad_len])


def test_native_aes():
    """测试原生AES实现"""
    # 测试AES-128
    key = b'\x2b\x7e\x15\x16\x28\xae\xd2\xa6\xab\xf7\x15\x88\x09\xcf\x4f\x3c'
    plaintext = b'Hello, World!123'  # 16字节
    
    aes = NativeAES(key)
    
    # 测试单块加密/解密
    ciphertext_block = aes.encrypt_block(plaintext)
    decrypted_block = aes.decrypt_block(ciphertext_block)
    
    print(f"原文: {plaintext}")
    print(f"密文: {ciphertext_block.hex()}")
    print(f"解密: {decrypted_block}")
    print(f"单块测试: {'通过' if plaintext == decrypted_block else '失败'}")
    
    # 测试带填充的加密/解密
    test_data = b"This is a test message for AES encryption!"
    ciphertext = aes.encrypt(test_data)
    decrypted = aes.decrypt(ciphertext)
    
    print(f"\n原文: {test_data}")
    print(f"密文: {ciphertext.hex()}")
    print(f"解密: {decrypted}")
    print(f"填充测试: {'通过' if test_data == decrypted else '失败'}")


if __name__ == "__main__":
    test_native_aes()
