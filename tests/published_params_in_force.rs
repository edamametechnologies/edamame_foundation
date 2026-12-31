//! The caller check's start rule reads the published params only once they
//! are in force: a refresh that found the published file counts as
//! "published this run" after foundation put its data in force, not when
//! the model's own update found it.
//!
//! A test binary of its own, so a process of its own: the params in force
//! and the published fact are once per process. The model is served
//! locally (no network), with a mode the embedded snapshot does not carry.
#![cfg(feature = "monitoring")]
#![cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]

use edamame_foundation::cve_detection_params_db::CVE_DETECTION_PARAMS_DB;
use edamame_foundation::vuln_detector_params::{
    self, params_from_published_json, CallerCheckMode, CallerCheckModeSource,
};
use threatmodels_rs::{CloudModel, UpdateStatus};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Serve `files` (path to body) over HTTP on the loopback; the base URL.
async fn serve(files: Vec<(String, Vec<u8>)>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let files = files.clone();
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 8192];
                let read = socket.read(&mut buffer).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buffer[..read]).to_string();
                let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                let response = match files.iter().find(|(served, _)| *served == path) {
                    Some((_, body)) => {
                        let mut out = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        )
                        .into_bytes();
                        out.extend_from_slice(body);
                        out
                    }
                    None => {
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_vec()
                    }
                };
                let _ = socket.write_all(&response).await;
            });
        }
    });
    base
}

#[tokio::test]
async fn the_published_mode_counts_only_once_it_is_in_force() {
    // As built: `record` embedded, nothing published this run.
    assert_eq!(
        vuln_detector_params::embedded_caller_check_mode(),
        CallerCheckMode::Record
    );
    assert_eq!(
        vuln_detector_params::caller_check_mode(),
        CallerCheckMode::Record
    );
    assert_ne!(
        vuln_detector_params::caller_check_mode_source(),
        CallerCheckModeSource::PublishedThisRun
    );
    assert!(!vuln_detector_params::published_params_in_force());

    // The model holds data that carries the published signature, with
    // `enforce`: the published file is found by its signature alone.
    let mut published: serde_json::Value = serde_json::from_str(&CVE_DETECTION_PARAMS_DB).unwrap();
    published["caller_check_mode"] = serde_json::json!("enforce");
    // Another publication than the embedded one: its own signature.
    published["signature"] = serde_json::json!("a-later-publication");
    let published = serde_json::to_string(&published).unwrap();
    let file = "cve-detection-params-db.json";
    let model = CloudModel::initialize(file.to_string(), &published, params_from_published_json)
        .unwrap()
        .with_authenticator(None);
    let signature = model.get_signature().await;
    let base = serve(vec![(
        // The signature beside the data, as the model asks for it
        // (`<name>.sig`, without the `.json`).
        format!("/main/{}.sig", file.trim_end_matches(".json")),
        signature.clone().into_bytes(),
    )])
    .await;
    let model = model.with_base_url(&base);

    // The model's own update finds the published file: the model knows it,
    // and the params in force are still the embedded ones. Read from the
    // model's fact, as before, the rule would serve `record` as the
    // published mode here.
    assert_eq!(
        model
            .update("main", false, params_from_published_json)
            .await
            .unwrap(),
        UpdateStatus::NotUpdated
    );
    assert!(model.published_confirmed());
    assert_ne!(
        vuln_detector_params::caller_check_mode_source(),
        CallerCheckModeSource::PublishedThisRun
    );
    assert_eq!(
        vuln_detector_params::caller_check_core_mode(),
        CallerCheckMode::Record
    );

    // Foundation's refresh: the model's data put in force, then published.
    assert_eq!(
        vuln_detector_params::update_params_model_for_tests(&model, "main", false)
            .await
            .unwrap(),
        UpdateStatus::NotUpdated
    );
    assert!(vuln_detector_params::published_params_in_force());
    assert_eq!(
        vuln_detector_params::caller_check_mode_source(),
        CallerCheckModeSource::PublishedThisRun
    );
    assert_eq!(
        vuln_detector_params::caller_check_mode(),
        CallerCheckMode::Enforce
    );
    assert_eq!(
        vuln_detector_params::caller_check_core_mode(),
        CallerCheckMode::Enforce
    );
}
