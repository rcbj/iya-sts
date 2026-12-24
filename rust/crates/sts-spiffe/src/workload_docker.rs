// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE `docker` WORKLOAD ATTESTOR
//! (`spiffe/spiffe_workload_attestor_docker.ts`), after SPIRE's: the
//! container a process runs in, as the Docker Engine, or Podman through the
//! same API, reports its labels, environment and image.
//!
//! **WHOSE SOCKET IS ASKED IS WHAT THE ANSWER IS WORTH.** A cgroup path that
//! names `libpod` is a Podman container. Its rootful socket is the
//! administrator's; a rootless one is in the caller's own runtime directory
//! and says what the caller likes, so such a container has no `docker`
//! selectors unless `spiffe.dockerUseRootlessPodman` is on.
//!
//! **IMAGE SIGNATURES ARE NOT VERIFIED HERE.** With
//! `spiffe.dockerSigstoreEnabled` on, an image must be signed, so a process
//! in any container is refused.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock};

use regex::Regex;
use serde_json::Value as Json;
use sts_core::errors::codes;
use sts_core::log::tag;

use crate::js;
use crate::ports::{on, text, LocalApi, Settings};
use crate::workload::{cgroup_paths, container_info};

/// `DockerWorkloadAttestor.VERIFIES`.
pub const VERIFIES: &str = "The Docker container the caller's process runs \
     in, as the Docker Engine reports its labels, environment and image.";

/// How often an API that does not answer is asked, as SPIRE's retryer does.
const ATTEMPTS: usize = 3;

static USER_SLICE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"/user-([0-9]+)\.slice/").ok());

/// Whether STS-SPIFFE-0142 was said by this process.
static ROOTLESS_SAID: AtomicBool = AtomicBool::new(false);

/// `DockerWorkloadAttestor`.
pub struct DockerContainers {
    pub settings: Arc<dyn Settings>,
    pub api: Arc<dyn LocalApi>,
}

/// `fillTemplate()`: SPIRE's template, `%d` the uid, once, and `%%` a
/// percent sign.
fn filled(template: &str, uid: u32) -> Result<String, String> {
    let mut out = String::new();
    let mut placeholders = 0;
    let mut rest = template.chars();
    while let Some(c) = rest.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        match rest.next() {
            Some('%') => out.push('%'),
            Some('d') => {
                out.push_str(&uid.to_string());
                placeholders += 1;
            }
            _ => {
                return Err("invalid podman_socket_path_template: template \
                            only supports escaped %% or the %d UID \
                            placeholder"
                    .into())
            }
        }
    }
    if placeholders != 1 {
        return Err("invalid podman_socket_path_template: template must \
                    contain exactly one %d UID placeholder"
            .into());
    }
    Ok(out)
}

/// A socket as it is configured, `unix://` or a bare path.
fn path_of(socket: &str) -> &str {
    socket.strip_prefix("unix://").unwrap_or(socket)
}

impl DockerContainers {
    fn set(&self, key: &str) -> String {
        text(&*self.settings, key)
    }

    /// `podmanSocket()` and `socketPath()`: whose socket is asked about a
    /// process with these cgroups. `None` where nobody's may be.
    fn socket(&self, paths: &[&str]) -> Result<Option<String>, String> {
        let podman = paths
            .iter()
            .find(|path| path.contains("libpod-") || path.contains("/libpod/"));
        let Some(path) = podman else {
            return Ok(Some(self.set("spiffe.dockerSocketPath")));
        };
        let user = USER_SLICE.as_ref().and_then(|p| p.captures(path));
        let Some(user) = user else {
            return Ok(Some(self.set("spiffe.dockerPodmanSocketPath")));
        };
        if !on(&*self.settings, "spiffe.dockerUseRootlessPodman") {
            if !ROOTLESS_SAID.swap(true, Ordering::Relaxed) {
                tracing::warn!(
                    "{}spiffe: a rootless Podman workload was not attested \
                     by the docker attestor ({path}): \
                     spiffe.dockerUseRootlessPodman is off, SPIRE's rule. \
                     Turn it on, and pair its entries with unix:uid or \
                     unix:user selectors. Said once per process.",
                    tag(codes::STS_SPIFFE_0142)
                );
            }
            return Ok(None);
        }
        match user[1].parse::<u32>() {
            Ok(uid) => {
                let set = self.set("spiffe.dockerPodmanSocketPathTemplate");
                filled(&set, uid).map(Some)
            }
            Err(e) => {
                tracing::warn!(
                    "spiffe: a rootless Podman uid in {path} could not be \
                     read ({e}), so the rootful Podman socket is asked, as \
                     SPIRE does."
                );
                Ok(Some(self.set("spiffe.dockerPodmanSocketPath")))
            }
        }
    }

    /// `engine()`: one document of the API. An answer that refuses is not
    /// asked for again.
    async fn read(&self, socket: &str, path: &str) -> Result<Json, String> {
        let version = self.set("spiffe.dockerApiVersion");
        let full = match version.strip_prefix('v').unwrap_or(&version) {
            "" => path.to_string(),
            version => format!("/v{version}{path}"),
        };
        let mut last = String::new();
        for _ in 0..ATTEMPTS {
            match self.api.get(path_of(socket), &full).await {
                Ok(body) => {
                    return serde_json::from_slice(&body).map_err(|e| {
                        format!(
                            "the Docker Engine did not answer {path} with \
                             JSON: {e}"
                        )
                    })
                }
                Err(e) => {
                    last = e.why;
                    if e.refused {
                        break;
                    }
                }
            }
        }
        Err(format!("the Docker Engine answered {path}: {last}"))
    }

    /// `attest()` for a process with this `/proc/<pid>/cgroup`: nothing for
    /// one in no container.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn attest(&self, cgroup: &str) -> Result<Vec<String>, String> {
        let id = container_info(cgroup, false)?.container_id;
        if id.is_empty() {
            return Ok(Vec::new());
        }
        let Some(socket) = self.socket(&cgroup_paths(cgroup))? else {
            return Ok(Vec::new());
        };
        if on(&*self.settings, "spiffe.dockerSigstoreEnabled") {
            return Err("spiffe.dockerSigstoreEnabled is on, and this \
                        service has no verifier of image signatures"
                .into());
        }
        let held = self
            .read(&socket, &format!("/containers/{id}/json"))
            .await?;
        let config = &held["Config"];
        let labels = config["Labels"].as_object().into_iter().flatten();
        let mut out: Vec<String> = labels
            .map(|(key, value)| {
                format!("label:{key}:{}", js::string(Some(value)))
            })
            .collect();
        let env = config["Env"].as_array().into_iter().flatten();
        out.extend(env.map(|one| format!("env:{}", js::string(Some(one)))));
        let name = js::text_or_empty(&config["Image"]);
        if name.is_empty() {
            return Ok(out);
        }
        out.push(format!("image_id:{name}"));
        // An image that cannot be inspected costs its digest, not the rest.
        let at = format!("/images/{}/json", js::encode_uri_component(&name));
        match self.read(&socket, &at).await {
            Ok(image) => {
                let digest = js::text_or_empty(&image["Id"]);
                if !digest.is_empty() {
                    out.push(format!("image_config_digest:{digest}"));
                }
            }
            Err(why) => tracing::debug!("spiffe: {why}"),
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use std::collections::HashMap;
    use std::sync::Mutex;

    use async_trait::async_trait;
    use serde_json::json;

    use super::*;
    use crate::ports::LocalRefusal;

    const ID: &str = "0123456789abcdef0123456789abcdef\
                      0123456789abcdef0123456789abcdef";

    struct Set(HashMap<&'static str, Json>);

    impl Settings for Set {
        fn value(&self, key: &str) -> Json {
            self.0.get(key).cloned().unwrap_or(Json::Null)
        }
    }

    /// An Engine that knows one container and one image, and says what it
    /// was asked.
    #[derive(Default)]
    struct Engine {
        asked: Mutex<Vec<String>>,
        answers: bool,
    }

    #[async_trait]
    impl LocalApi for Engine {
        async fn get(
            &self,
            socket: &str,
            path: &str,
        ) -> Result<Vec<u8>, LocalRefusal> {
            self.asked.lock().unwrap().push(format!("{socket} {path}"));
            let body = if !self.answers {
                None
            } else if path.contains("/containers/") {
                Some(json!({ "Config": { "Labels": { "app": "web" },
                    "Env": ["A=b"], "Image": "r/web:1" } }))
            } else {
                Some(json!({ "Id": "sha256:aa" }))
            };
            body.map(|b| b.to_string().into_bytes())
                .ok_or(LocalRefusal {
                    refused: false,
                    why: "it answered 500".into(),
                })
        }
    }

    fn over(
        answers: bool,
        more: &[(&'static str, Json)],
    ) -> (Arc<Engine>, DockerContainers) {
        let engine = Arc::new(Engine {
            answers,
            ..Engine::default()
        });
        let mut set = HashMap::from([
            ("spiffe.dockerSocketPath", json!("unix:///run/docker.sock")),
            ("spiffe.dockerPodmanSocketPath", json!("/run/podman.sock")),
            (
                "spiffe.dockerPodmanSocketPathTemplate",
                json!("unix:///run/user/%d/podman.sock"),
            ),
        ]);
        set.extend(more.iter().cloned());
        let of = DockerContainers {
            settings: Arc::new(Set(set)),
            api: engine.clone(),
        };
        (engine, of)
    }

    fn docker() -> String {
        format!("0::/system.slice/docker-{ID}.scope\n")
    }

    fn rootless() -> String {
        format!("0::/user.slice/user-1000.slice/libpod-{ID}.scope/container\n")
    }

    #[tokio::test]
    async fn a_container_is_what_the_engine_says_of_it() {
        let version = [("spiffe.dockerApiVersion", json!("v1.44"))];
        let (engine, of) = over(true, &version);
        assert_eq!(
            of.attest(&docker()).await.unwrap(),
            [
                "label:app:web",
                "env:A=b",
                "image_id:r/web:1",
                "image_config_digest:sha256:aa"
            ]
        );
        assert_eq!(
            *engine.asked.lock().unwrap(),
            [
                format!("/run/docker.sock /v1.44/containers/{ID}/json"),
                "/run/docker.sock /v1.44/images/r%2Fweb%3A1/json".to_string()
            ]
        );
        assert!(of.attest("0::/user.slice\n").await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_engine_that_does_not_answer_fails_the_attestation() {
        let (engine, of) = over(false, &[]);
        assert!(of.attest(&docker()).await.is_err());
        assert_eq!(engine.asked.lock().unwrap().len(), ATTEMPTS);
    }

    #[tokio::test]
    async fn a_rootless_container_is_attested_only_where_it_is_let() {
        let (engine, of) = over(true, &[]);
        assert!(of.attest(&rootless()).await.unwrap().is_empty());
        assert!(engine.asked.lock().unwrap().is_empty());

        let let_in = [("spiffe.dockerUseRootlessPodman", json!(true))];
        let (engine, of) = over(true, &let_in);
        assert!(!of.attest(&rootless()).await.unwrap().is_empty());
        let asked = engine.asked.lock().unwrap()[0].clone();
        assert!(asked.starts_with("/run/user/1000/podman.sock "), "{asked}");

        let (engine, of) = over(true, &[]);
        let rootful = format!("0::/machine.slice/libpod-{ID}.scope\n");
        assert!(!of.attest(&rootful).await.unwrap().is_empty());
        let asked = engine.asked.lock().unwrap()[0].clone();
        assert!(asked.starts_with("/run/podman.sock "), "{asked}");
    }

    #[tokio::test]
    async fn where_images_must_be_signed_a_container_is_refused() {
        let signed = [("spiffe.dockerSigstoreEnabled", json!(true))];
        let (engine, of) = over(true, &signed);
        assert!(of.attest(&docker()).await.is_err());
        assert!(engine.asked.lock().unwrap().is_empty());
    }

    #[test]
    fn a_template_names_the_uid_once() {
        assert_eq!(filled("/run/%%/%d.sock", 7).unwrap(), "/run/%/7.sock");
        assert!(filled("/run/x.sock", 7).is_err());
        assert!(filled("/run/%d/%d.sock", 7).is_err());
        assert!(filled("/run/%s/%d.sock", 7).is_err());
        assert!(filled("/run/%d%", 7).is_err());
    }
}
