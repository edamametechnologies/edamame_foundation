//! A browser an agent opened for its user.
//!
//! An agent that shows a page (its sign-in page, a link the user clicked)
//! asks the system to open it. When no browser is running, the browser is then
//! started below the agent and lives on as the user's own, with every window
//! opened in it since. It is not the agent: a stop leaves it, and what it
//! started, alone.
//!
//! A browser the agent drives is the agent's. It is told from the other by
//! what it was started with: a browser opened on a page is given the address
//! and nothing else than the published `arguments`. Only a browser in a folder
//! that takes an administrator to write to counts, so that no program of the
//! agent can pass for one.

use super::engine::{image_tool_name, normalize_path};
use crate::agent_visibility_params::AgentOpenedBrowsersJSON;

/// The published browsers of one platform.
#[derive(Default)]
pub(super) struct Browsers {
    /// The names and the folders of each.
    known: Vec<(Vec<String>, Vec<String>)>,
    arguments: Vec<String>,
}

impl Browsers {
    pub(super) fn of(published: Option<&AgentOpenedBrowsersJSON>, platform: &str) -> Self {
        let Some(published) = published else {
            return Self::default();
        };
        Self {
            known: published
                .browsers
                .iter()
                .filter(|browser| browser.platforms.iter().any(|name| name == platform))
                .map(|browser| (browser.names.clone(), browser.folders.clone()))
                .collect(),
            arguments: published.arguments.clone(),
        }
    }

    /// Whether the program at `image`, started as `argv`, is a browser that
    /// was opened on a page. Without its command line it cannot be told, and
    /// stays what it is below: the agent's.
    pub(super) fn is_the_users(&self, image: &str, argv: Option<&[String]>) -> bool {
        let Some([_, given @ ..]) = argv else {
            return false;
        };
        let Some(tool) = image_tool_name(image) else {
            return false;
        };
        let path = normalize_path(image);
        // `c:/program files/...`: the folder starts after the drive.
        let path = match path.as_bytes() {
            [letter, b':', b'/', ..] if letter.is_ascii_alphabetic() => &path[2..],
            _ => path.as_str(),
        };
        let is_known = self.known.iter().any(|(names, folders)| {
            names.contains(&tool) && folders.iter().any(|folder| path.starts_with(folder))
        });
        let is_an_address = |argument: &str| {
            let argument = argument.to_ascii_lowercase();
            argument.starts_with("https://") || argument.starts_with("http://")
        };
        is_known
            && !path.split('/').any(|name| name == "..")
            && given.iter().any(|argument| is_an_address(argument))
            && given.iter().all(|argument| {
                is_an_address(argument) || self.arguments.iter().any(|known| known == argument)
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn published(platform: &str) -> Browsers {
        let published = crate::agent_visibility_params::agent_opened_browsers();
        Browsers::of(published.as_ref(), platform)
    }

    fn is_the_users(browsers: &Browsers, image: &str, given: &[&str]) -> bool {
        let argv: Vec<String> = std::iter::once(&image)
            .chain(given)
            .map(|argument| argument.to_string())
            .collect();
        browsers.is_the_users(image, Some(&argv))
    }

    const EDGE: &str = "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe";
    const PAGE: &str = "https://accounts.example.com/device?user_code=ABCD-EFGH";

    #[test]
    fn a_browser_opened_on_a_page_is_the_users() {
        let windows = published("windows");
        for (image, given) in [
            (EDGE, vec!["--single-argument", PAGE]),
            (
                "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
                vec!["--single-argument", PAGE],
            ),
            (
                "D:\\Program Files\\Mozilla Firefox\\firefox.exe",
                vec!["-osint", "-url", PAGE],
            ),
        ] {
            assert!(is_the_users(&windows, image, &given), "{image}");
        }
        let linux = published("linux");
        for image in [
            "/opt/google/chrome/chrome",
            "/usr/lib/firefox/firefox",
            "/snap/firefox/5091/usr/lib/firefox/firefox",
        ] {
            assert!(is_the_users(&linux, image, &[PAGE]), "{image}");
        }
        // The file of one system names none on another.
        assert!(!is_the_users(&linux, EDGE, &["--single-argument", PAGE]));
    }

    #[test]
    fn a_browser_an_agent_drives_is_the_agents() {
        let windows = published("windows");
        for given in [
            vec!["--remote-debugging-port=9222", PAGE],
            vec!["--headless=new", "--single-argument", PAGE],
            vec!["--user-data-dir=C:\\x", PAGE],
            vec!["--load-extension=C:\\x", PAGE],
            vec!["--renderer-cmd-prefix=calc", PAGE],
            vec!["--single-argument", "file:///C:/Users/dev/.ssh/id_rsa"],
            // Nothing says what it was opened for.
            vec!["--single-argument"],
            vec![],
        ] {
            assert!(!is_the_users(&windows, EDGE, &given), "{given:?}");
        }
        assert!(!windows.is_the_users(EDGE, None));
        assert!(!windows.is_the_users(EDGE, Some(&[])));
    }

    #[test]
    fn a_program_that_only_has_a_browsers_name_or_folder_is_the_agents() {
        let windows = published("windows");
        for image in [
            "C:\\Users\\dev\\AppData\\Local\\Temp\\msedge.exe",
            "C:\\Users\\dev\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
            "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\..\\..\\x\\msedge.exe",
            "\\\\server\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
            "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\tool.exe",
        ] {
            let given = ["--single-argument", PAGE];
            assert!(!is_the_users(&windows, image, &given), "{image}");
        }
        let linux = published("linux");
        assert!(!is_the_users(&linux, "/home/dev/opt/chrome", &[PAGE]));
        // Without a published list, every program below an agent is its own.
        assert!(!is_the_users(&Browsers::default(), EDGE, &[PAGE]));
    }
}
