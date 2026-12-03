# Third-party notices

Quantify's own code is MIT-licensed. This does not relicense its dependencies.

## Android Open Source Project apksig

Source and public test fixtures are from the Android Open Source Project,
licensed under Apache License 2.0. The original license is retained at
`vendor/apksig/LICENSE`. Source provenance and hashes are in
`vendor/apksig/SOURCE.json`; test fixture provenance is in
`fixtures/FIXTURE_MANIFEST.json`.

The source archive is unmodified. The generated build copy receives the
two-line provider-name adaptation recorded in
`patches/apksig-android-compat.patch`. The original source headers remain.

## Bouncy Castle

`org.bouncycastle:bcprov-jdk15to18:1.87` is distributed under the Bouncy Castle
license (an MIT-style license). Its original license is included in the
dependency distribution. See <https://www.bouncycastle.org/licence.html>.
The exact artifact SHA-256 is checked before core compilation.

## Build and test dependencies

Gradle, the Android Gradle plugin, Android SDK, AndroidX test libraries, and
JUnit retain their respective licenses. They are not representations of an
independent audit or endorsement of Quantify.
