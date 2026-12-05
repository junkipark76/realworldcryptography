# 13장 하드웨어 암호

실제 HSM·TPM·스마트카드 없이 **동작 원리와 대표 공격을 시뮬레이션**한다.

## 핵심 개념
- **위협 모델의 변화**: 공격자가 기기를 손에 쥐고 있다면(스마트카드, IoT, 휴대폰) 수학이 아니라 구현을 공격한다.
- **HSM·보안 요소**: 키를 하드웨어 밖으로 내보내지 않고 내부에서 서명·복호화만 한다. PIN 시도 횟수를 제한해 무차별 대입을 막는다.
- **TPM과 측정 부팅**: 부팅 단계마다 다음 단계의 해시를 PCR에 `PCR = H(PCR || 측정값)`으로 확장한다. 데이터를 특정 PCR 값에 **봉인(seal)**하면 같은 소프트웨어로 부팅했을 때만 풀린다(예: 디스크 암호화 키).
- **부채널 공격**: 실행 시간, 전력, 전자파로 비밀이 샌다. 비밀에 의존하는 분기·조기 종료를 없앤 **상수 시간** 구현이 대응책이다.
- **결함 주입 공격**: 전압·클럭·레이저로 연산 중 오류를 일으킨다. RSA-CRT 서명의 한쪽만 틀리면 `gcd(s^e - m, n)`으로 n이 인수분해된다(Bellcore 공격). 서명 후 검증하는 것이 대응책이다.

## 파일
| 파일 | 내용 |
|---|---|
| `hardware_crypto.py` | `SimulatedHSM`(핸들로만 키 사용, PIN 잠금 `LockedError`), `SimulatedTPM`·`boot`(PCR 확장, seal/unseal), `TimingOracle`·`timing_attack`(비교 바이트 수로 시간 모사), `rsa_crt_sign`·`fault_attack`·`rsa_crt_sign_checked`. |

## 테스트가 보여 주는 것
| 테스트 | 시연 내용 |
|---|---|
| `test_hsm_signs_without_exposing_key` | 로그인 전 사용 불가, 로그인 후 서명은 되지만 키를 꺼내는 API는 없다. |
| `test_hsm_pin_lockout` | PIN 3회 실패 후 잠겨 올바른 PIN도 거부. |
| `test_tpm_unseal_only_in_same_boot_state` | 같은 부팅 체인에서만 봉인 해제, 커널이 바뀌면 실패. |
| `test_pcr_depends_on_order` | 같은 측정값이라도 순서가 다르면 PCR이 다르다. |
| `test_timing_attack_recovers_mac` | **공격 시연**: 조기 종료 비교의 시간 차로 MAC 태그를 바이트 단위로 알아낸다(2^256 대신 256×32번). |
| `test_constant_time_compare_leaks_nothing` | 상수 시간 비교는 모든 입력에 같은 시간 → 공격 실패. |
| `test_rsa_crt_signature_correct` | CRT 서명이 정상 검증된다. |
| `test_fault_attack_factors_modulus` | **공격 시연**: 결함 서명 하나로 비밀 소수 p를 복구. |
| `test_fault_countermeasure` | 서명 후 검증하는 대응책이 결함 서명 출력을 막는다. |

## 실행
```bash
pytest part2/ch13_hardware_cryptography -v
```
