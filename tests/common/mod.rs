//! Shared helpers across integration test targets (`integration_tests`, `cli_tests`).

#![allow(dead_code)]

use std::path::PathBuf;

use sqlx::postgres::PgPoolOptions;
use tempfile::TempDir;
use uuid::Uuid;

pub fn base_database_url() -> String {
    std::env::var("TEST_DATABASE_URL")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| {
            std::env::var("DATABASE_URL")
                .ok()
                .filter(|v| !v.trim().is_empty())
        })
        .unwrap_or_else(|| {
            panic!(
                "integration tests require PostgreSQL: set TEST_DATABASE_URL (or DATABASE_URL) \
                 to a connection string whose role has CREATEDB, e.g.\n  \
                 DATABASE_URL=\"postgres://messenger:messenger_dev_password@localhost:5432/messenger\" \
                 cargo test --test integration_tests\n\
                 (start Postgres with `docker compose up -d`). Run `cargo test --test \
                 custom_db_tests` for the Postgres-free subset."
            )
        })
}

pub fn derive_db_urls(base_url: &str, new_db: &str) -> (String, String) {
    let (without_query, query) = match base_url.split_once('?') {
        Some((base, q)) => (base, format!("?{q}")),
        None => (base_url, String::new()),
    };
    let (prefix, _) = without_query
        .rsplit_once('/')
        .expect("DATABASE_URL must contain /<database>");
    (
        format!("{prefix}/postgres{query}"),
        format!("{prefix}/{new_db}{query}"),
    )
}

/// Drops the per-test database when it goes out of scope, including when the test
/// panics, so failed assertions never leak `messenger_test_*` databases.
pub struct DbGuard {
    pub admin_url: String,
    pub db_name: String,
}

impl Drop for DbGuard {
    fn drop(&mut self) {
        let admin_url = self.admin_url.clone();
        let db_name = self.db_name.clone();
        // Drop cannot be async: run the cleanup on a dedicated thread with its own
        // runtime so it works regardless of the (possibly unwinding) caller runtime.
        let cleanup = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("cleanup runtime");
            rt.block_on(async move {
                match PgPoolOptions::new()
                    .max_connections(1)
                    .connect(&admin_url)
                    .await
                {
                    Ok(pool) => {
                        if let Err(err) = sqlx::query(&format!(
                            r#"DROP DATABASE IF EXISTS "{db_name}" WITH (FORCE)"#
                        ))
                        .execute(&pool)
                        .await
                        {
                            eprintln!("WARNING: failed to drop test database {db_name}: {err}");
                        }
                        pool.close().await;
                    }
                    Err(err) => {
                        eprintln!("WARNING: cannot connect to drop test database {db_name}: {err}")
                    }
                }
            });
        });
        let _ = cleanup.join();
    }
}

pub struct IsolatedPgDb {
    pub db_url: String,
    pub guard: DbGuard,
}

/// Creates a fresh isolated `messenger_test_<uuid>` PostgreSQL database and returns
/// its connection URL along with a drop guard that tears it down automatically.
pub async fn create_isolated_pg_db() -> IsolatedPgDb {
    let base = base_database_url();
    let db_name = format!("messenger_test_{}", Uuid::new_v4().simple());
    let (admin_url, db_url) = derive_db_urls(&base, &db_name);

    let admin_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&admin_url)
        .await
        .expect("connect to postgres admin database");
    sqlx::query(&format!(r#"CREATE DATABASE "{db_name}""#))
        .execute(&admin_pool)
        .await
        .expect("create isolated test database (does the role have CREATEDB?)");
    admin_pool.close().await;

    IsolatedPgDb {
        db_url,
        guard: DbGuard { admin_url, db_name },
    }
}

pub struct TestTlsCerts {
    pub dir: TempDir,
    pub ca_pem: String,
    pub ca_path: PathBuf,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
}

/// Generates an ephemeral CA and localhost/127.0.0.1 leaf certificate in a tempdir.
pub fn generate_test_tls_certs() -> TestTlsCerts {
    let dir = TempDir::new().expect("tempdir for TLS certs");
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_issuer = rcgen::Issuer::new(ca_params, ca_key);

    let server_params = rcgen::CertificateParams::new(vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
    ])
    .unwrap();
    let server_key = rcgen::KeyPair::generate().unwrap();
    let server_cert = server_params
        .signed_by(&server_key, &ca_issuer)
        .unwrap();

    let ca_pem = ca_cert.pem();
    let ca_path = dir.path().join("ca.pem");
    let cert_path = dir.path().join("server.crt");
    let key_path = dir.path().join("server.key");
    std::fs::write(&ca_path, &ca_pem).unwrap();
    std::fs::write(&cert_path, server_cert.pem()).unwrap();
    std::fs::write(&key_path, server_key.serialize_pem()).unwrap();

    TestTlsCerts {
        dir,
        ca_pem,
        ca_path,
        cert_path,
        key_path,
    }
}
