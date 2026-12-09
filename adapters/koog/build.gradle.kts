plugins {
    kotlin("jvm") version "2.3.20"
    kotlin("plugin.serialization") version "2.3.20"
}

group = "io.github.abdalrahmanalqaroot"
version = "0.1.0"

repositories {
    mavenCentral()
}

val koogVersion = "1.4.0"

sourceSets {
    create("example") {
        compileClasspath += sourceSets.main.get().output + sourceSets.main.get().compileClasspath
        runtimeClasspath += output + compileClasspath + sourceSets.main.get().runtimeClasspath
    }
}

dependencies {
    api("ai.koog:agents-tools:$koogVersion")
    api("ai.koog:serialization-core:$koogVersion")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.9.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.10.2")
    testImplementation(kotlin("test"))
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.10.2")
}

kotlin {
    jvmToolchain(17)
}

tasks.test {
    useJUnitPlatform()
}

tasks.register<JavaExec>("runExample") {
    classpath = sourceSets["example"].runtimeClasspath
    mainClass.set("ExampleKt")
}
