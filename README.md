# tili (틸리)

스마트폰과 태블릿을 나만의 무선 데스크톱 컨트롤러로 바꾸는 커스터마이징 플랫폼.

[공통 Swift 패키지](packages/SharedSwift)에 QR v1 데이터 검증과 일회용 인증 로직을 구현했다. macOS 메뉴바 Agent와 iOS/iPadOS 앱의 시작 화면에서 공통 패키지의 QR 규격 버전을 확인할 수 있다.

## 앱 빌드 및 실행

Swift 6 이상을 제공하는 Xcode에서 `Tili.xcodeproj`를 연다. 메뉴바 Agent는 `TiliAgent` scheme에서 **My Mac**을 대상으로, 모바일 앱은 `Tili` scheme에서 iPhone 또는 iPad 시뮬레이터를 대상으로 Run한다. Agent 실행 후 메뉴바에 있는 데스크톱 아이콘을 연다.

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
