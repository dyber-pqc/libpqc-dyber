/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Scala binding. It wraps the Java binding (package com.dyber.pqc), whose
 * sources are compiled into this project, and loads the same JNI library,
 * libpqc_jni, built by ../java/build-jni.sh:
 *
 *   sh ../java/build-jni.sh       # needs an installed libpqc
 *   sbt test                      # or: PQC_JNI_DIR=<dir> sbt test
 */

// Directory holding libpqc_jni (default: where build-jni.sh puts it).
lazy val jniDir = settingKey[File]("Directory containing libpqc_jni")

lazy val root = (project in file("."))
  .settings(
    name := "pqc-scala",
    organization := "com.dyber",
    version := "1.0.0",
    scalaVersion := "3.3.9",
    crossScalaVersions := Seq("2.13.18", "3.3.9"),

    Compile / unmanagedSourceDirectories +=
      baseDirectory.value / ".." / "java" / "src" / "main" / "java",
    javacOptions ++= Seq("--release", "11"),
    scalacOptions ++= Seq("-release", "11", "-deprecation", "-feature"),

    libraryDependencies ++= Seq(
      "org.scalatest" %% "scalatest" % "3.2.19" % Test,
    ),

    jniDir := sys.env.get("PQC_JNI_DIR").map(file)
      .getOrElse(baseDirectory.value / ".." / "java"),
    Test / fork := true,
    Test / javaOptions += s"-Djava.library.path=${jniDir.value.getAbsolutePath}",

    licenses := Seq("Apache-2.0 OR MIT" -> url("https://opensource.org/licenses/Apache-2.0")),
    homepage := Some(url("https://github.com/dyber-pqc/libpqc-dyber")),
  )
