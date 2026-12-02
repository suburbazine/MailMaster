use std::env;

fn main() {
    let dir = sqlcipher_src::source_dir();
    let ltc_include = dir.join(sqlcipher_src::LIBTOMCRYPT_INCLUDE_DIR);

    let mut build = cc::Build::new();
    build
        .include(&dir)
        .include(&ltc_include)
        .file(dir.join(sqlcipher_src::SOURCE_FILE))
        .define("SQLITE_HAS_CODEC", None)
        .define("SQLCIPHER_CRYPTO_LIBTOMCRYPT", None)
        .define("SQLITE_TEMP_STORE", Some("2"))
        .define("SQLITE_EXTRA_INIT", Some("sqlcipher_extra_init"))
        .define("SQLITE_EXTRA_SHUTDOWN", Some("sqlcipher_extra_shutdown"))
        .define("SQLITE_ENABLE_FTS5", None)
        .define("SQLITE_ENABLE_JSON1", None)
        .define("SQLITE_ENABLE_RTREE", None)
        .define("SQLITE_THREADSAFE", Some("1"))
        .define("SQLITE_DQS", Some("0"))
        .define("SQLITE_DEFAULT_MEMSTATUS", Some("0"))
        .define("SQLITE_MAX_EXPR_DEPTH", Some("0"))
        .define("SQLITE_OMIT_DEPRECATED", None)
        .define("SQLITE_OMIT_SHARED_CACHE", None)
        .define("SQLITE_USE_ALLOCA", None)
        .define("SQLITE_SECURE_DELETE", None)
        // LibTomCrypt configuration (symmetric ciphers/hashes/HMAC/PBKDF2 only — no external LibTomMath)
        .define("LTC_SOURCE", None)
        .define("LTC_NO_TEST", None)
        .define("LTC_NO_PROTOTYPES", None)
        .define("LTC_NO_FILE", None)
        .define("LTC_NO_ASM", None)
        .warnings(false);

    for src in sqlcipher_src::LIBTOMCRYPT_SOURCES {
        build.file(dir.join(src));
    }

    let target = env::var("TARGET").unwrap_or_default();
    if target.contains("windows") {
        // Windows cryptographic RNG (CryptGenRandom / BCrypt) in LibTomCrypt/SQLCipher
        println!("cargo:rustc-link-lib=advapi32");
    } else if target.contains("linux") && !target.contains("android") {
        println!("cargo:rustc-link-lib=pthread");
        println!("cargo:rustc-link-lib=dl");
        println!("cargo:rustc-link-lib=m");
    } else if target.contains("android") {
        println!("cargo:rustc-link-lib=log");
        println!("cargo:rustc-link-lib=m");
    }

    build.compile("sqlcipher_ltc");
    println!("cargo:rerun-if-changed=build.rs");
}
