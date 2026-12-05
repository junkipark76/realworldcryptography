# 9장 보안 전송

## 핵심 개념
- **보안 전송 프로토콜**: 핸드셰이크에서 키 교환(5장)과 인증(7장 서명, 인증서)을 하고, 이후 레코드 계층에서 AEAD(4장)로 데이터를 보호한다.
- **TLS 1.3**: 핸드셰이크 1-RTT, 임시 (EC)DHE만 허용해 전방 비밀성 보장, 서버 인증서로 서버를 인증한다.
- **PKI와 인증서 검증**: 클라이언트는 신뢰하는 루트 CA에서 서버 인증서까지 서명 체인을 확인하고, 인증서의 이름이 접속한 호스트명과 같은지 확인한다. 둘 중 하나라도 빠지면 중간자 공격에 열린다.
- **Noise 프로토콜 프레임워크**: 인증서 없이 정적 키로 상호 인증하는 단순한 핸드셰이크 설계 도구. 핸드셰이크 패턴(`XX` 등)을 토큰(`e`, `s`, `ee`, `es`, `se`)으로 기술하고, 모든 메시지를 transcript 해시(`h`)와 체이닝 키(`ck`)에 섞는다.
- **프롤로그**: 핸드셰이크 전에 양쪽이 합의한 정보(버전 협상 등)를 해시에 넣어, 다르면 실패하게 해 다운그레이드를 막는다.

## 파일
| 파일 | 내용 |
|---|---|
| `secure_transport.py` | **TLS 1.3**: `make_ca`/`issue_server_cert`로 테스트용 PKI 생성, `server_context`/`client_context`, 표준 `ssl` 모듈의 메모리 BIO로 소켓 없이 핸드셰이크하는 `tls_exchange`. **Noise XX**: `Noise_XX_25519_ChaChaPoly_SHA256`를 명세대로 구현한 `CipherState`/`SymmetricState`/`NoiseXX`와 `noise_xx_handshake`. |

## 테스트가 보여 주는 것
| 테스트 | 시연 내용 |
|---|---|
| `test_tls13_handshake_and_record` | TLS 1.3으로 협상되고, 요청이 서버에 전달되며, 전송 바이트에 평문 요청이 보이지 않는다. |
| `test_tls_rejects_wrong_hostname` | 유효한 인증서라도 호스트명(`evil.test`)이 다르면 거부. |
| `test_tls_rejects_untrusted_ca` | 신뢰하지 않는 CA가 발급한 체인은 거부. |
| `test_noise_xx_mutual_authentication_and_transport` | 양쪽이 같은 핸드셰이크 해시를 얻고 상대 정적 키를 확인한 뒤 양방향 암호 통신. |
| `test_noise_static_keys_are_hidden_on_the_wire` | XX 패턴은 정적 공개키를 암호화해 보내므로 회선에 드러나지 않는다(신원 은닉). |
| `test_noise_tampered_handshake_fails` | 핸드셰이크 메시지 1비트 변조 시 AEAD 검증 실패. |
| `test_noise_prologue_mismatch_detected` | 프롤로그(`v1` vs `v2`)가 다르면 핸드셰이크 실패 → 다운그레이드 탐지. |

## 실행
```bash
pytest part2/ch09_secure_transport -v
```
