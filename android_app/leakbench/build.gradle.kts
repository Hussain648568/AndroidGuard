plugins {
    alias(libs.plugins.android.application)
}

android {
    namespace = "com.fyp.leakbench"
    compileSdk {
        version = release(37)
    }

    defaultConfig {
        applicationId = "com.fyp.leakbench"
        minSdk = 24
        targetSdk = 37
        versionCode = 1
        versionName = "1.0"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }
}
