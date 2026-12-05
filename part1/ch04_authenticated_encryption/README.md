# 4장 인증 암호화

## 핵심 개념
- **블록 암호와 운영 모드**: AES는 16바이트 블록 단위 순열이다. ECB는 같은 평문 블록이 같은 암호문이 되어 패턴이 드러난다.
- **패딩(PKCS#7)**: CBC처럼 블록 단위 모드는 평문 길이를 블록 배수로 맞춘다.
- **암호화만으로는 부족하다**: 인증이 없으면 암호문을 조작할 수 있다. CBC + HMAC(Encrypt-then-MAC)으로 무결성을 더한다.
- **AEAD**: AES-GCM, ChaCha20-Poly1305는 암호화와 인증을 한 번에 하고, 암호화하지 않는 연관 데이터(AAD)도 인증한다.
- **nonce 재사용 금지**: GCM/CTR에서 같은 (키, nonce)를 두 번 쓰면 키스트림이 같아져 두 평문의 XOR가 노출된다.

## 파일
| 파일 | 내용 |
|---|---|
| `authenticated_encryption.py` | `pkcs7_pad`/`pkcs7_unpad`, `aes_ecb_encrypt`, `cbc_hmac_encrypt`/`decrypt`(Encrypt-then-MAC), `gcm_encrypt`/`decrypt`, `chacha_encrypt`/`decrypt`, `xor`. |

## 테스트가 보여 주는 것
| 테스트 | 시연 내용 |
|---|---|
| `test_pkcs7_roundtrip` | 길이 0·1·15·16·17바이트 입력 모두 블록 배수로 패딩되고, 떼면 원문이 된다. |
| `test_ecb_leaks_patterns` | **약점 시연**: 같은 평문 블록이 ECB에선 같은 암호문 블록이 된다. |
| `test_cbc_hmac_roundtrip_and_tamper` | CBC+HMAC 왕복. IV 1비트만 바꿔도 MAC 검증에서 복호화 전에 거부. |
| `test_aead_roundtrip_aad_and_tamper` | GCM·ChaCha20-Poly1305 왕복. 암호문이나 AAD가 바뀌면 실패. |
| `test_gcm_nonce_reuse_leaks_xor_of_plaintexts` | **공격 시연**: nonce를 재사용하면 `C1 XOR C2 = P1 XOR P2`가 된다. |

## 실행
```bash
pytest part1/ch04_authenticated_encryption -v
```
