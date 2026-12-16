//! authctl — admin helper.
//!
//!   authctl gen-secrets                       print new AUTH_PEPPER / AUTH_HMAC_KEY / AUTH_DATA_KEY
//!   authctl create-hr <code> <first> <last> <YYYY-MM-DD> <username>
//!                                             create the first HR account (prints a temporary password)
//!   authctl verify-log                        verify the auth_events hash chain
//!
//! create-hr / verify-log need DATABASE_URL (+ the AUTH_* secrets for create-hr).

use auth_service::{
    api::{insert_employee, validate_new_employee},
    audit::{self, ChainStatus, Event},
    crypto::{DataCipher, Passwords, Secrets},
};
use std::sync::Arc;

#[tokio::main]
async fn main() {
    let a: Vec<String> = std::env::args().collect();
    let r = match a.get(1).map(String::as_str) {
        Some("gen-secrets") => {
            print!("{}", Secrets::generate_env());
            Ok(())
        }
        Some("create-hr") if a.len() == 7 => create_hr(&a[2..]).await,
        Some("verify-log") => verify().await,
        _ => {
            eprintln!("usage:\n  authctl gen-secrets\n  authctl create-hr <code> <first> <last> <YYYY-MM-DD> <username>\n  authctl verify-log");
            std::process::exit(2);
        }
    };
    if let Err(e) = r {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

type R = Result<(), Box<dyn std::error::Error + Send + Sync>>;

async fn pool() -> Result<sqlx::PgPool, Box<dyn std::error::Error + Send + Sync>> {
    let url = std::env::var("DATABASE_URL").map_err(|_| "DATABASE_URL not set")?;
    Ok(sqlx::PgPool::connect(&url).await?)
}

async fn create_hr(a: &[String]) -> R {
    let s = Secrets::from_env()?;
    let bd = validate_new_employee(&a[0], &a[1], &a[2], &a[3], &a[4], "hr")?;
    let db = pool().await?;
    let (id, temp) = insert_employee(&db, Arc::new(Passwords::new(s.pepper)), &DataCipher::new(&s.data_key), (&a[0], &a[1], &a[2], bd, &a[4], "hr"))
        .await
        .map_err(|e| format!("{e:?}"))?;
    audit::append(&db, Event {
        event: "employee_created".into(),
        employee_id: Some(id),
        actor: Some("authctl".into()),
        reason: Some("role=hr (bootstrap)".into()),
        ip: "127.0.0.1".into(),
        risk: 40,
        ..Default::default()
    })
    .await?;
    println!("created HR account\n  id:                 {id}\n  username:           {}\n  temporary password: {temp}\n(must be changed at first login)", a[4]);
    Ok(())
}

async fn verify() -> R {
    match audit::verify_chain(&pool().await?).await? {
        ChainStatus::Ok { rows } => {
            println!("OK — {rows} events, hash chain intact");
            Ok(())
        }
        ChainStatus::Broken { at_id, why } => Err(format!("LOG TAMPERED at id {at_id}: {why}").into()),
    }
}
