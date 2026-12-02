/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Kotlin binding. It wraps the Java binding (package com.dyber.pqc), whose
 * sources are compiled into this module, and loads the same JNI library,
 * libpqc_jni, built by ../java/build-jni.sh:
 *
 *   sh ../java/build-jni.sh            # needs an installed libpqc
 *   gradle test                        # or: gradle test -Ppqc.jni.dir=<dir>
 */

import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    kotlin("jvm") version "2.1.21"
    `java-library`
    `maven-publish`
}

group = "com.dyber"
version = "1.0.0"

repositories {
    mavenCentral()
}

sourceSets {
    main {
        java.srcDir("../java/src/main/java")
    }
}

dependencies {
    testImplementation(kotlin("test"))
}

java {
    sourceCompatibility = JavaVersion.VERSION_11
    targetCompatibility = JavaVersion.VERSION_11
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_11)
    }
}

// Directory holding libpqc_jni (default: where build-jni.sh puts it).
val jniDir: String = (findProperty("pqc.jni.dir") as String?)
    ?: file("../java").absolutePath

tasks.test {
    useJUnitPlatform()
    systemProperty("java.library.path", jniDir)
    testLogging {
        events("passed", "skipped", "failed")
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
}

publishing {
    publications {
        create<MavenPublication>("maven") {
            groupId = "com.dyber"
            artifactId = "pqc-kotlin"
            from(components["java"])

            pom {
                name.set("libpqc-dyber Kotlin Bindings")
                description.set("Kotlin wrapper for libpqc-dyber post-quantum cryptography library")
                url.set("https://github.com/dyber-pqc/libpqc-dyber")
                licenses {
                    license {
                        name.set("Apache-2.0 OR MIT")
                    }
                }
            }
        }
    }
}
