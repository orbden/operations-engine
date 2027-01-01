// Operation errors carry the finished result (`PostCommit`) and protocol responses are
// returned as `Err` on purpose; boxing every one of them would only move the size.
#![allow(clippy::result_large_err)]

pub mod agent_config;
#[cfg(unix)]
pub mod agent_configure;
#[cfg(unix)]
pub mod agent_helper;
pub mod agent_lifecycle;
pub mod agent_registry;
#[cfg(unix)]
pub mod agent_run;
pub mod agent_systemd;
#[cfg(unix)]
pub mod agent_tool;
pub mod agent_validate;
#[cfg(unix)]
pub mod application_install;
pub mod backup_create;
pub mod backup_delete;
pub mod backup_deploy;
pub mod backup_import_remote;
#[cfg(unix)]
pub mod backup_install_rclone;
#[cfg(target_os = "linux")]
pub mod backup_lock;
#[cfg(unix)]
pub mod backup_probe;
pub mod backup_recover;
pub mod backup_schedule;
pub mod backup_trigger;
#[cfg(unix)]
pub mod backup_verify;
pub mod cli;
pub mod clock;
pub mod cms_cache;
pub mod cms_maintenance;
pub mod cms_safe_mode;
pub mod commands;
pub mod compose;
#[cfg(unix)]
pub mod compose_action;
pub mod compose_config;
pub mod config;
pub mod cron;
pub mod db_export;
pub mod db_provision;
pub mod db_restore;
pub mod db_tool;
pub mod deploy;
#[cfg(unix)]
pub mod deployment_recovery;
#[cfg(unix)]
mod dir_lock;
#[cfg(unix)]
pub mod docker_container;
#[cfg(unix)]
pub mod docker_prune;
pub mod docker_resource;
pub mod drupal_action;
pub mod drupal_clone;
pub mod drupal_site;
#[cfg(unix)]
pub mod drupal_update;
#[cfg(unix)]
pub mod drupal_watchdog;
pub mod engine;
pub mod error;
pub mod failpoint;
pub mod filesystem;
mod host_name;
pub mod ingress;
pub mod joomla_cache;
pub mod joomla_clone;
pub mod joomla_update;
#[cfg(unix)]
pub mod journal;
pub mod maria_drop;
pub mod maria_readonly_user;
pub mod maria_slow_log;
pub mod maria_user;
pub mod mariadb_migrate;
pub mod meilisearch_upgrade;
pub mod mutation;
pub mod nextcloud_update;
pub mod node_app;
pub mod node_build;
pub mod node_build_cache;
pub mod node_ingress;
pub(crate) mod node_pm;
pub mod operation_status;
#[cfg(unix)]
pub mod panel_state;
pub mod permissions;
pub mod pg_drop;
pub mod pg_provision;
pub mod pg_user;
pub mod pinned_download;
pub mod process;
pub mod protocol;
#[cfg(unix)]
pub mod recovery_evidence;
pub mod releases_prune;
pub mod rollback;
pub mod runtime_config;
#[cfg(unix)]
pub mod runtime_patch_status;
pub mod rust_limits;
pub mod secret_result;
pub mod security_affected;
pub mod security_automatic;
pub mod security_baseline;
pub mod security_feed;
#[cfg(unix)]
pub mod security_timer;
pub mod service_patch_window;
pub mod site;
pub mod site_admin;
#[cfg(unix)]
pub mod site_archive;
#[cfg(unix)]
pub mod site_create;
#[cfg(unix)]
pub mod site_create_host;
#[cfg(unix)]
pub mod site_delete;
#[cfg(unix)]
mod site_delete_host;
pub mod site_enroll;
pub mod site_error_pages;
#[cfg(unix)]
pub mod site_file;
#[cfg(unix)]
pub mod site_identity;
#[cfg(unix)]
pub mod site_inspect_backup;
#[cfg(unix)]
pub mod site_list;
pub mod site_manifest;
pub mod site_migrate_runtime;
#[cfg(unix)]
pub mod site_probe;
pub mod site_reconcile;
pub mod site_root;
#[cfg(unix)]
pub mod ssh_authorized_keys;
#[cfg(unix)]
pub mod stack_deploy;
pub mod stack_service;
#[cfg(unix)]
pub mod static_artifact;
pub mod system_autoupdates;
pub mod system_autoupdates_install;
pub mod system_base_packages;
#[cfg(unix)]
pub mod system_docker_access;
#[cfg(unix)]
pub mod system_install_docker;
pub mod system_netdata;
#[cfg(unix)]
pub mod system_service;
#[cfg(target_os = "linux")]
pub mod system_signal;
pub mod system_sshd_hardening;
pub mod system_start_docker;
#[cfg(unix)]
pub mod system_swap;
pub mod system_updates_apply;
pub mod system_updates_check;
#[cfg(unix)]
pub mod system_updates_status;
mod systemd;
pub mod tar_extract;
#[cfg(test)]
pub(crate) mod test_support;
pub mod tool_manage;
pub mod transaction;
pub mod update_bundle;
pub mod update_db;
pub mod update_steps;
pub mod util;
pub mod valkey;
pub mod wordpress;
pub mod wordpress_bounded_action;
pub mod wordpress_clone;
#[cfg(unix)]
pub mod wordpress_debug_log;
pub mod wordpress_drop_tables;
pub mod wordpress_import;
pub mod wordpress_install;
pub mod wordpress_migrate_export;
pub mod wordpress_migrate_import;
pub mod wordpress_multisite_delete_site;
pub mod wordpress_rotate_credentials;
pub mod wordpress_smtp_relay;
pub mod wordpress_update;
pub mod wordpress_valkey_config;

use cli::{Cli, Command};
use error::ErrorCode;
use protocol::{Response, ResponseBuildError};

pub fn execute(cli: Cli) -> Response {
    let operation = cli.command.operation();
    #[cfg(unix)]
    let journal_plan = journal::auto::plan(&cli.command);
    let response = match cli.command {
        Command::Version => commands::version::run(),
        Command::Backup { command } => commands::backup::run(command),
        Command::Capabilities => commands::capabilities::run(),
        Command::Doctor => commands::doctor::run(),
        Command::Operation { command } => commands::operation::run(command),
        Command::Site { command } => commands::site::run(command),
        Command::Engine { command } => commands::engine::run(command),
        Command::Ingress { command } => commands::ingress::run(command),
        Command::Runtime { command } => commands::runtime_config::run(command),
        Command::Cron { command } => commands::cron::run(command),
        Command::Db { command } => commands::db_restore::run(command),
        Command::Compose { command } => commands::compose_config::run(command),
        Command::Meilisearch { command } => commands::meilisearch::run(command),
        Command::Permissions { command } => commands::permissions::run(command),
        Command::Wordpress { command } => commands::wordpress::run(command),
        Command::Application { command } => commands::application::run(command),
        Command::Drupal { command } => commands::drupal::run(command),
        Command::Joomla { command } => commands::joomla::run(command),
        Command::Nextcloud { command } => commands::nextcloud::run(command),
        Command::Cms { command } => commands::cms::run(command),
        Command::Node { command } => commands::node::run(command),
        Command::Tool { command } => commands::tool::run(command),
        #[cfg(unix)]
        Command::Security { command } => commands::security::run(command),
        #[cfg(not(unix))]
        Command::Security { command } => Ok(protocol::Response::failure(
            command.operation(),
            error::ErrorCode::UnsupportedPlatform,
            "security updates require a Unix host",
        )),
        Command::Agent { command } => commands::agent::run(command),
        Command::System { command } => commands::system::run(command),
        Command::Stack { command } => commands::stack::run(command),
        Command::Journal { command } => commands::journal::run(command),
        Command::PanelState { command } => commands::panel_state::run(command),
    };

    let response = response.unwrap_or_else(|error| internal_error(operation, error));
    #[cfg(unix)]
    if let Some(plan) = &journal_plan {
        journal::auto::record(plan, &response);
    }
    response
}

fn internal_error(operation: &'static str, _error: ResponseBuildError) -> Response {
    Response::failure(
        operation,
        ErrorCode::InternalSerializationError,
        "The operation result could not be encoded safely",
    )
}

#[cfg(unix)]
pub mod static_ingress;
#[cfg(unix)]
pub mod static_publish;
#[cfg(unix)]
pub mod static_publish_host;
