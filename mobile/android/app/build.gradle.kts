plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

val releaseKeystore = providers.environmentVariable("PERSONA_ANDROID_KEYSTORE")
val releaseStorePassword = providers.environmentVariable("PERSONA_ANDROID_STORE_PASSWORD")
val releaseKeyAlias = providers.environmentVariable("PERSONA_ANDROID_KEY_ALIAS")
val releaseKeyPassword = providers.environmentVariable("PERSONA_ANDROID_KEY_PASSWORD")

android {
    namespace = "com.persona.mobile"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.persona.mobile"
        minSdk = 26
        targetSdk = 36
        versionCode = 1
        versionName = "0.1.0"
        // jniLibs 由 CI 注入 arm64 的 libpersona_mobile.so（desktop-build.yml
        // android job：cargo ndk 产出后拷入 src/main/jniLibs/arm64-v8a）；
        // x86_64 供模拟器实测（jniLibs/x86_64 本地构建，CI 不产出）。
        // 限定这两个 ABI 防其余设备运行时 UnsatisfiedLinkError
        ndk {
            abiFilters += listOf("arm64-v8a", "x86_64")
        }
    }

    buildFeatures { buildConfig = true }

    signingConfigs {
        if (releaseKeystore.isPresent) {
            create("production") {
                storeFile = file(releaseKeystore.get())
                storePassword = releaseStorePassword.get()
                keyAlias = releaseKeyAlias.get()
                keyPassword = releaseKeyPassword.get()
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
            signingConfig = signingConfigs.findByName("production")
        }
        create("nightly") {
            initWith(getByName("release"))
            signingConfig = signingConfigs.getByName("debug")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.biometric:biometric:1.1.0")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("com.google.android.material:material:1.12.0")
}
