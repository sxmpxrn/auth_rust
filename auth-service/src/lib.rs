//! auth-service: employee login + directory, issuing STS tokens.

pub mod alerts;
pub mod api;
pub mod audit;
pub mod config;
pub mod crypto;
pub mod guard;
pub mod proxy;
pub mod sts_client;
pub mod web;
