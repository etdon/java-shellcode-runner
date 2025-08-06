<p align="center">  
    <img src="https://tools.etdon.com/placeholder-image/generate?width=1012&height=253&background-color=36a122&text=java-shellcode-runner&text-color=ffffff" width=830 height=207>    
</p>

<div align="center">

![Windows](https://img.shields.io/badge/Windows-white?style=for-the-badge&logo=github&label=Platform&color=%230173b3)
![x64](https://img.shields.io/badge/x64-white?style=for-the-badge&logo=mingww64&label=Architecture&color=%233fb911)
![x86](https://img.shields.io/badge/x86-white?style=for-the-badge&logo=mingww64&label=Architecture&color=%233fb911)
![Java](https://img.shields.io/badge/Java-white?style=for-the-badge&logo=github&label=Language&color=%23b07219)
![Apache Maven](https://img.shields.io/badge/Apache%20Maven-white?style=for-the-badge&logo=apache-maven&label=Building&color=%23C71A36)

</div>

## 🔰 Introduction

Basic shellcode runner based on the [winj](https://github.com/etdon/winj) library. You can either provide no parameters to run the default shellcode which will open `calc.exe` or provide your own shellcode as the first argument: `java -jar ... "\xC3"`.

## 🚀 Getting Started

> [!IMPORTANT]
> Requirements:
> - Java 22

🪶 Maven:
```xml
<repository>
    <id>etdon-repo</id>
    <url>https://repo.etdon.com/repository/maven-snapshots/</url>
</repository>
```

```xml
<dependency>
    <groupId>com.etdon</groupId>
    <artifactId>java-shellcode-runner</artifactId>
    <version>1.0.0-SNAPSHOT</version>
</dependency>
```

🐘 Gradle:
```groovy
maven {         
    url = uri("https://repo.etdon.com/repository/maven-snapshots/")
}
```

```groovy
dependencies {
    implementation 'com.etdon:java-shellcode-runner:1.0.0-SNAPSHOT'
}
```

## 📦 Building
The build management tool used for this project is [Apache Maven][build_tool]. Executing the following command will install the compiled artifact into your local repository if no critical issues occur during any of the lifecycle phases.
```
mvn clean install
```

[build_tool]: https://maven.apache.org/
