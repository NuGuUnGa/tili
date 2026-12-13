# tili (틸리)

스마트폰과 태블릿을 나만의 무선 데스크톱 컨트롤러로 바꾸는 커스터마이징 플랫폼.

[공통 Swift 패키지](packages/SharedSwift)에 QR v1 데이터 검증과 일회용 인증 로직을 구현했다. macOS 메뉴바 Agent와 iOS/iPadOS 앱의 시작 화면에서 공통 패키지의 QR 규격 버전을 확인할 수 있다.

## 앱 빌드 및 실행

TLS 신원 생성에 필요한 Security SDK를 제공하는 Xcode 26.3 이상에서 `Tili.xcodeproj`를 연다. 메뉴바 Agent는 `TiliAgent` scheme에서 **My Mac**을 대상으로, 모바일 앱은 `Tili` scheme에서 iPhone 또는 iPad 시뮬레이터를 대상으로 Run한다. Agent 실행 후 메뉴바에 있는 데스크톱 아이콘을 연다.

저장소 루트에서 서명 없이 빌드를 확인할 수 있다.

```sh
xcodebuild -project Tili.xcodeproj -scheme TiliAgent \
  -destination 'generic/platform=macOS' CODE_SIGNING_ALLOWED=NO build
xcodebuild -project Tili.xcodeproj -scheme Tili \
  -destination 'generic/platform=iOS Simulator' CODE_SIGNING_ALLOWED=NO build
```

## 공통 패키지

```sh
xcrun swift build --package-path packages/SharedSwift
xcrun swift test --package-path packages/SharedSwift
```

상세 검증 절차와 v0.1 명세는 [workspace 개발 문서](https://github.com/NuGuUnGa/workspace/blob/main/docs/DEVELOPMENT.md)에서 확인한다. 작업 전에 [공식 개발 지침](https://github.com/NuGuUnGa/workspace/blob/main/AGENTS.md)을 읽는다.

라이선스는 미정이다.

## 로컬 WSS 확인

macOS Agent 메뉴에서 로컬 WSS 서버를 시작한다. Debug 빌드에서는 메뉴의 **전송 검증 인수 복사**로 공개 주소, 포트, 인증서 지문을 복사할 수 있다. 이를 `Tili` scheme의 Run 인수에 설정하거나 시뮬레이터에서 실행한다.

```sh
xcrun simctl launch '<simulator-id>' com.nuguunga.tili --wss-check '<host>' '<port>' '<leaf-sha256>'
```

앱에서 **페어링 준비 완료**가 표시되면 WSS 연결과 서버 신원 검증이 끝난 상태다. 이 단계의 메시지는 WebSocket 제어 프레임으로 제한한다. 로컬 Wi-Fi 설정 또는 앱 권한에 따라 연결이 차단될 수 있다.

## QR 페어링

1. Mac과 iPhone/iPad를 같은 Wi-Fi에 연결한다. Agent 메뉴에서 로컬 WSS 서버를 시작하고 **QR 페어링 시작**을 선택한다.
2. iPhone/iPad에서 **페어링 QR 스캔**을 선택한다. 카메라와 로컬 네트워크 권한은 앱이 요청할 때 허용한다.
3. Agent의 QR을 스캔한다. 두 앱에 **페어링 인증 완료**가 표시되면 일회용 인증이 끝난 것이다. 이 단계에서는 장기 세션을 발급하거나 저장하지 않는다.

QR은 120초 후 만료된다. **QR 재발급** 또는 **페어링 취소**를 선택하면 기존 QR을 다시 사용할 수 없다.
