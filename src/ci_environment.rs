//! Whether this process runs in a CI/CD job, by what the CI systems set.

/// The variables a CI system sets in its jobs. `CI` is set by most of them;
/// the others name the system.
const CI_VARIABLES: [&str; 13] = [
    "CI",
    "GITHUB_ACTIONS",
    "GITLAB_CI",
    "JENKINS_HOME",
    "CIRCLECI",
    "TRAVIS",
    // Azure Pipelines
    "TF_BUILD",
    "BITBUCKET_BUILD_NUMBER",
    "TEAMCITY_VERSION",
    "DRONE",
    "BUILDKITE",
    // AWS CodeBuild
    "CODEBUILD_BUILD_ID",
    // Google Cloud Build
    "BUILDER_OUTPUT",
];

/// Whether the environment of this process is a CI job's.
pub fn is_ci_environment() -> bool {
    names_a_ci_job(|name| std::env::var(name).is_ok())
}

fn names_a_ci_job(is_set: impl Fn(&str) -> bool) -> bool {
    CI_VARIABLES.iter().any(|name| is_set(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn any_of_the_systems_names_a_job() {
        for name in CI_VARIABLES {
            assert!(names_a_ci_job(|asked| asked == name), "{name}");
        }
        assert!(!names_a_ci_job(|_| false));
        assert!(!names_a_ci_job(|asked| asked == "HOME"));
    }
}
