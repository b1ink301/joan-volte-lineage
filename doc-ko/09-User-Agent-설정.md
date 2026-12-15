# 09. User-Agent 덮어쓰기 설정

2026-12-11 작업분. 시험하는 사람이 원하는 User-Agent 문자열을 대신 보내게 하는 설정을
추가했습니다. **기본 동작은 바뀌지 않습니다.**

> **2026-12-15 덧붙임 (kr10).** 국내 3사에서는 기본값이 바뀝니다. 설정이 없어도
> `TTA-VoLTE/2.0 <모델>/<빌드> Device_Type/Android_Phone <통신사>` 를 보내고, 통신사
> 이름은 유심을 따라갑니다. 이 설정은 여전히 최우선이며 `#MODEL#` `#BUILD#`
> `#OPERATOR#` 자리표시와 `own`(자체 문자열) 값을 받습니다. 다른 나라 통신사의 동작은
> 그대로입니다. 자세한 내용은 [13-LGU-첫-등록-시도.md](13-LGU-첫-등록-시도.md).

## 왜 필요한가

이 스택은 `joan-ims/<버전>`을 보냅니다. 국내 3사의 순정 설정은 다음 형식입니다.

```
TTA-VoLTE/#TTAV# #MODEL#/#KR_SW_VERSION# #DEVICE_TYPE# #OPERATOR
```

통신사가 이 형식이나 단말 모델로 등록을 걸러내는지는 모릅니다. 등록이 거절됐을 때
원인이 User-Agent인지 다른 것인지 가리려면, 문자열만 바꿔서 다시 시도해 보는 수단이
필요합니다.

## 사용법

설정:

```bash
adb shell settings put global joan_user_agent 'TTA-VoLTE/2.0 LM-V500N/V500N40d Device_Type/Android_Phone SKT'
```

해제(원래 값으로):

```bash
adb shell settings delete global joan_user_agent
```

- 다음 REGISTER부터 적용됩니다. 비행기 모드를 켰다 끄면 됩니다. 재부팅은 필요 없습니다.
- 입력한 문자열을 **그대로** 보냅니다. 토큰 치환은 하지 않습니다.
- trace에 `user-agent override on len=…`, `off`, `REFUSED` 중 하나가 남고, 프로파일
  요약 줄에 `ua=override`로 표시됩니다.
- 통신사 프로파일이 User-Agent를 보내지 않는 경우에도 설정하면 보냅니다.

### 거부되는 값

출력 가능한 ASCII가 아닌 문자(줄바꿈, 탭, 한글 등)가 들어 있거나 200자를 넘으면 통째로
거부하고 원래 값을 보냅니다. 줄바꿈이 들어가면 SIP 헤더를 임의로 추가할 수 있기
때문입니다.

## 넣을 문자열 후보 (미확인)

2026-12-11에 사용자가 전달한 후보입니다. **정확하지 않을 수 있다는 단서가 붙은 값**이고,
이 저장소 자료나 실제 캡처로 확인한 것이 아닙니다.

```
TTA-VoLTE/2.0 LM-V500N/V500N40d Device_Type/Android_Phone SKT
TTA-VoLTE/2.0 LM-V500N/V500N40d Device_Type/Android_Phone KT
TTA-VoLTE/2.0 LM-V500N/V500N40d Device_Type/Android_Phone LGU
```

순정 설정의 형식(`TTA-VoLTE/#TTAV# #MODEL#/#KR_SW_VERSION# #DEVICE_TYPE# #OPERATOR`)과
토큰 개수와 순서는 맞습니다. 각 토큰의 실제 치환값(`2.0`, `V500N40d`,
`Device_Type/Android_Phone`, 통신사 표기)이 맞는지는 확인할 근거가 없습니다.

확실히 하려면 순정 펌웨어 상태의 V50이 실제로 보낸 REGISTER를 봐야 합니다.

### 참고한 저장소: xfy25/V50-IMS-VoLTE

<https://github.com/xfy25/V50-IMS-VoLTE> 를 확인했습니다(README, 동작 설명 문서,
변경 이력, 파일 목록, 커밋·이슈·릴리스).

- LG 순정 IMS 바이너리(`Ims6.apk`, `libims.lge.so` 등)를 Pixel Experience 14에 옮겨
  심는 APatch 모듈입니다. 이 저장소처럼 IMS 스택을 새로 구현한 것이 아닙니다.
- 대상은 V50(LM-V500N) + Pixel Experience 14(Android 14) + APatch 한 가지 조합입니다.
  `telephony-common.jar`를 그 ROM에 맞춰 고친 것으로 덮어쓰므로, LineageOS 22(Android
  15)에 그대로 쓸 수 없습니다.
- 포함된 통신사 설정은 `configuration.OPEN.CN.xml`(중국 오픈마켓용)입니다. 읽은 범위
  안에는 한국 통신사, `TTA-VoLTE`, User-Agent 값, IPsec 알고리즘에 대한 언급이
  없었습니다. 따라서 **위 User-Agent 후보를 이 저장소로 확인할 수는 없었습니다.**
- 통화와 IMS 문자가 된다고 적혀 있으나, 어느 통신사에서 시험했는지는 나와 있지 않습니다.
- 읽지 않은 파일: `configuration.OPEN.CN.xml`, `ike_conf.xml`, 스크립트 본문, 릴리스 zip.

순정 IMS를 그대로 쓰는 방식이라 User-Agent와 3DES 문제가 생기지 않는다는 장점은
있지만, LG 독점 바이너리 재배포와 ROM 버전 고정이라는 제약이 있습니다.

## 시험 순서 제안

1. 먼저 설정 없이 등록을 시도합니다.
2. 성공하면 이 설정은 필요 없습니다.
3. 실패하면 캡처에서 거절 응답을 확인하고, IPsec(→ [08](08-3DES-대응-조사.md)) 문제가
   아니라면 이 설정을 넣고 다시 시도합니다.
4. 설정을 넣었을 때만 등록된다면 통신사가 User-Agent로 거른다는 뜻입니다.

한 번에 하나만 바꿔야 원인을 가릴 수 있습니다.

## 설계상 유의점

원본 스택은 다른 제조사나 통신사의 문자열을 흉내 내지 않는다는 원칙을 갖고 있고, 그
기본값은 그대로 두었습니다. 이 설정은 기기와 회선의 주인이 직접 입력했을 때만
동작하며, 스택이 스스로 순정 문자열을 만들어 보내지는 않습니다.

## 파일

| 파일 | 변경 |
|---|---|
| `JoanSipBuilder.java` | `setUserAgentOverride()`, `cleanUserAgent()`, `userAgentOverridden()` |
| `JoanDriver.java` | `Settings.Global` `joan_user_agent` 읽기, trace |
| `tests/java/.../TestJoanSip.java` | 덮어쓰기, 거부 조건, 해제 테스트 |

빌드 버전은 `0.4.0-alpha75-kr2` (versionCode 87)입니다. 이 빌드는 아직 V50에 설치하지
않았습니다.

## 검증

호스트 테스트 전체 통과. 실기와 실망에서는 검증하지 않았습니다.

## 실망 결과 (2026-12-14, SKT)

SKT용 후보 문자열을 넣자 SKT의 401 응답에 `Security-Server`가 생겼습니다. 즉 이
문자열은 SKT가 정식 단말로 인식하는 형식입니다(각 토큰 값이 순정과 완전히 같은지는
여전히 미확인). 자세한 내용은 [10-SKT-첫-등록-시도.md](10-SKT-첫-등록-시도.md)의
"순정 형식 User-Agent 시험"을 참고하세요.

## 참고: leodroid99/Korean-LG-Universal-IMS

같은 원본(JoanIms)에서 갈라진 Magisk 모듈입니다. 원본 APK의 smali를 패치하는 방식이고
IMS 엔진 소스는 들어 있지 않습니다. 읽은 범위에서 참고할 점:

- User-Agent 후보가 다릅니다: `TTA-VoLTE/3.0 <모델>/<빌드> Device_Type/Android_Phone OMD`
  (SKT·KT의 첫 후보는 통신사 이름이 아니라 `OMD`), 둘째 후보는
  `Device-Type/Android_Phone <통신사>`.
- 국내 번호를 국제 형식으로 바꿉니다: `tel:0…` → `tel:+82…`, 114는
  `tel:114;phone-context=+82`.
- INVITE에 `Supported: 100rel, timer, replaces`를 넣습니다.
- 실기 보고는 LG U+뿐입니다(V30 LineageOS 22.2, V50S). SKT·KT는 "보장하지 않음"이고
  V50은 "실기 검증 필요"로 적혀 있습니다.
- IPsec에 관한 내용은 읽은 범위에 없었습니다.

이 값들은 그 저장소의 선택일 뿐 SKT에서 검증된 것이 아닙니다.
