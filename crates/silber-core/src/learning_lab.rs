//! Offline, defensive cybersecurity lessons and quiz grading.

use chrono::Utc;
use serde::Serialize;
use silber_common::{LessonId, ModuleId, Result, SilberError};

use crate::{ModuleDescriptor, ModuleStatus, SecurityModule};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LessonLevel {
    Beginner,
    Intermediate,
    Advanced,
}

impl LessonLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Beginner => "Beginner",
            Self::Intermediate => "Intermediate",
            Self::Advanced => "Advanced",
        }
    }

    const fn progression_order() -> &'static [Self] {
        &[Self::Beginner, Self::Intermediate, Self::Advanced]
    }
}

pub struct Lesson {
    id: LessonId,
    level: LessonLevel,
    title: &'static str,
    summary: &'static str,
    objectives: &'static [&'static str],
    content: &'static str,
    questions: &'static [QuizQuestion],
}

impl Lesson {
    pub const fn id(&self) -> LessonId {
        self.id
    }

    pub const fn level(&self) -> LessonLevel {
        self.level
    }

    pub const fn title(&self) -> &'static str {
        self.title
    }

    pub const fn summary(&self) -> &'static str {
        self.summary
    }

    pub const fn objectives(&self) -> &'static [&'static str] {
        self.objectives
    }

    pub const fn content(&self) -> &'static str {
        self.content
    }

    pub const fn questions(&self) -> &'static [QuizQuestion] {
        self.questions
    }
}

pub struct QuizQuestion {
    prompt: &'static str,
    choices: &'static [&'static str],
    correct_choice: usize,
    explanation: &'static str,
}

impl QuizQuestion {
    pub const fn prompt(&self) -> &'static str {
        self.prompt
    }

    pub const fn choices(&self) -> &'static [&'static str] {
        self.choices
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct LessonOverview {
    pub id: LessonId,
    pub level: LessonLevel,
    pub title: &'static str,
    pub summary: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct LabReport {
    pub generated_at: String,
    pub lessons: Vec<LessonOverview>,
}

pub struct QuizFeedback {
    pub question: &'static str,
    pub correct: bool,
    pub correct_choice: &'static str,
    pub explanation: &'static str,
}

pub struct QuizResult {
    pub score_percent: u8,
    pub correct_count: usize,
    pub total_questions: usize,
    pub feedback: Vec<QuizFeedback>,
}

const NETWORKING_QUESTIONS: &[QuizQuestion] = &[
    QuizQuestion {
        prompt: "What does an IP address primarily identify?",
        choices: &[
            "A network interface's address used to route packets",
            "A person's identity",
            "The encryption key for a connection",
        ],
        correct_choice: 0,
        explanation: "IP addresses help route packets between network interfaces; they do not prove who a user is.",
    },
    QuizQuestion {
        prompt: "What is a sensible first step when investigating a reported connection problem?",
        choices: &[
            "Disable all network protections",
            "Record the time, affected service, and observed error",
            "Assume the remote service is malicious",
        ],
        correct_choice: 1,
        explanation: "A small set of factual observations provides a safe basis for troubleshooting.",
    },
];

const DNS_QUESTIONS: &[QuizQuestion] = &[
    QuizQuestion {
        prompt: "What does a DNS A record contain?",
        choices: &[
            "A mail server priority value",
            "An IPv4 address associated with a name",
            "A complete history of website visits",
        ],
        correct_choice: 1,
        explanation: "An A record maps a DNS name to an IPv4 address. AAAA records are used for IPv6.",
    },
    QuizQuestion {
        prompt: "What does a cached DNS answer mean?",
        choices: &[
            "The answer is guaranteed to be permanently current",
            "The answer was cryptographically verified in every case",
            "A resolver may reuse a prior answer until its TTL expires",
        ],
        correct_choice: 2,
        explanation: "Caching improves efficiency, but the record's TTL limits how long a resolver should reuse it.",
    },
];

const HTTP_QUESTIONS: &[QuizQuestion] = &[
    QuizQuestion {
        prompt: "What does HTTPS add to HTTP when correctly configured?",
        choices: &[
            "A guarantee that the website's content is harmless",
            "Automatic protection from every application bug",
            "TLS protection for the connection and authenticated server identity",
        ],
        correct_choice: 2,
        explanation: "TLS can protect confidentiality and integrity in transit and authenticate the server name; it does not certify content safety.",
    },
    QuizQuestion {
        prompt: "Which statement about an HTTP status code is accurate?",
        choices: &[
            "It proves the user's identity",
            "It describes the server's response outcome, not whether the content is trustworthy",
            "It encrypts the response body",
        ],
        correct_choice: 1,
        explanation: "Status codes describe response semantics. Encryption is provided by TLS, not by the status code.",
    },
];

const TLS_QUESTIONS: &[QuizQuestion] = &[
    QuizQuestion {
        prompt: "What does hostname verification check?",
        choices: &[
            "That the server's software has no vulnerabilities",
            "That the certificate is valid for the hostname the client intended to contact",
            "That the certificate was issued by any organization",
        ],
        correct_choice: 1,
        explanation: "Hostname verification compares the requested name with certificate identity fields such as Subject Alternative Names.",
    },
    QuizQuestion {
        prompt: "Why is parsing a certificate not enough to establish trust?",
        choices: &[
            "A parsed certificate automatically proves the server is safe",
            "Certificate parsing checks the site's business practices",
            "Parsing reads fields; trust also requires checks such as chain, validity, and hostname verification",
        ],
        correct_choice: 2,
        explanation: "A certificate can be syntactically readable but expired, untrusted, or issued for a different hostname.",
    },
];

const HEADERS_QUESTIONS: &[QuizQuestion] = &[
    QuizQuestion {
        prompt: "What is a useful role of Content-Security-Policy?",
        choices: &[
            "Encrypting all server-side database files",
            "Replacing authorization checks on the server",
            "Restricting which sources a browser may use for selected content types",
        ],
        correct_choice: 2,
        explanation: "A well-designed CSP is a browser-enforced defense-in-depth policy; it does not replace server-side security.",
    },
    QuizQuestion {
        prompt: "How should a missing security header be interpreted?",
        choices: &[
            "As proof that the entire site is compromised",
            "As evidence that a specific browser defense is absent, with impact assessed in context",
            "As proof that all other controls are effective",
        ],
        correct_choice: 1,
        explanation: "A missing header is one configuration observation, not conclusive evidence of compromise or overall security.",
    },
];

const AUTH_QUESTIONS: &[QuizQuestion] = &[
    QuizQuestion {
        prompt: "What is the difference between authentication and authorization?",
        choices: &[
            "They are two names for the same check",
            "Authentication verifies identity; authorization decides permitted actions",
            "Authentication encrypts data; authorization decrypts it",
        ],
        correct_choice: 1,
        explanation: "Applications should verify identity and separately enforce permissions for each protected operation.",
    },
    QuizQuestion {
        prompt: "What is a defensive session-management practice?",
        choices: &[
            "Place session tokens in public URLs",
            "Reuse the same session token for every user",
            "Use unpredictable session tokens and invalidate them at logout",
        ],
        correct_choice: 2,
        explanation: "Unpredictable tokens and reliable invalidation reduce the chance that an exposed token remains useful.",
    },
];

const CONFIG_QUESTIONS: &[QuizQuestion] = &[
    QuizQuestion {
        prompt: "A sample configuration contains an exposed secret. What is the safest response?",
        choices: &[
            "Test the secret against production services",
            "Avoid copying it, report its location through an approved channel, and rotate it if authorized",
            "Publish the secret to warn other users",
        ],
        correct_choice: 1,
        explanation: "Do not use or redistribute exposed credentials. Follow the owner's response process and rotate only with authorization.",
    },
    QuizQuestion {
        prompt: "Why should a service bind only to interfaces it needs?",
        choices: &[
            "It makes authentication unnecessary",
            "It guarantees the service has no software defects",
            "It can reduce unintended network exposure",
        ],
        correct_choice: 2,
        explanation: "Limiting listening interfaces can reduce exposure, but it does not replace patching, authentication, or access controls.",
    },
];

const INCIDENT_QUESTIONS: &[QuizQuestion] = &[
    QuizQuestion {
        prompt: "A synthetic log shows several failed sign-ins. What is an appropriate first response?",
        choices: &[
            "Delete the log so the alert clears",
            "Preserve relevant logs and correlate the events with approved monitoring data",
            "Assume a breach occurred without checking evidence",
        ],
        correct_choice: 1,
        explanation: "Preserving evidence and correlating trusted records supports a proportionate, evidence-based investigation.",
    },
    QuizQuestion {
        prompt: "Why record times and sources during an incident review?",
        choices: &[
            "To prove intent without further evidence",
            "To make the event details public",
            "To support a traceable timeline and distinguish observations from assumptions",
        ],
        correct_choice: 2,
        explanation: "A traceable timeline supports later review while keeping factual observations separate from interpretation.",
    },
];

const EVIDENCE_QUESTIONS: &[QuizQuestion] = &[
    QuizQuestion {
        prompt: "Which statement is the strongest evidence-based conclusion?",
        choices: &[
            "The entire application is definitely vulnerable",
            "The specified check observed a missing header in this response",
            "No issues exist because one check passed",
        ],
        correct_choice: 1,
        explanation: "A conclusion should stay within the scope of the observation and avoid generalizing beyond collected evidence.",
    },
    QuizQuestion {
        prompt: "What should an assessor do when a required check could not run?",
        choices: &[
            "Report it as passed",
            "Invent a likely result",
            "Mark it not assessed and explain the limitation",
        ],
        correct_choice: 2,
        explanation: "Unavailable evidence must remain an explicit limitation, not be converted into a pass or fabricated finding.",
    },
];

static LESSONS: &[Lesson] = &[
    Lesson {
        id: LessonId::NetworkingBasics,
        level: LessonLevel::Beginner,
        title: "Networking Basics",
        summary: "Understand addresses, packets, and simple defensive troubleshooting.",
        objectives: &[
            "Describe how IP addresses help route packets.",
            "Distinguish observations from assumptions during troubleshooting.",
        ],
        content: "Devices exchange data in packets. IP addresses help networks route those packets to interfaces; they are not proof of a person's identity. For safe troubleshooting, record the affected service, time, and exact error before changing configuration. This lesson uses concepts only and does not contact a network.",
        questions: NETWORKING_QUESTIONS,
    },
    Lesson {
        id: LessonId::DnsFundamentals,
        level: LessonLevel::Beginner,
        title: "DNS Fundamentals",
        summary: "Learn how names resolve and what common DNS records represent.",
        objectives: &[
            "Explain the purpose of DNS name resolution.",
            "Recognize A and AAAA records and the role of caching.",
        ],
        content: "The Domain Name System lets applications look up data associated with names. A records contain IPv4 addresses; AAAA records contain IPv6 addresses. Resolvers can cache answers for the record's time-to-live (TTL). A DNS answer is useful evidence about name resolution, but it does not establish ownership, reputation, or the safety of a service.",
        questions: DNS_QUESTIONS,
    },
    Lesson {
        id: LessonId::HttpAndHttps,
        level: LessonLevel::Beginner,
        title: "HTTP and HTTPS",
        summary: "Compare web request semantics with the protection provided by TLS.",
        objectives: &[
            "Explain the role of HTTP methods and status codes.",
            "Describe what HTTPS protects and what it does not prove.",
        ],
        content: "HTTP defines request and response semantics, including methods, headers, and status codes. HTTPS carries HTTP over TLS. With correct TLS validation, the connection can protect data in transit and authenticate the intended server name. HTTPS does not prove that the site is benign, that its application is bug-free, or that its content is accurate.",
        questions: HTTP_QUESTIONS,
    },
    Lesson {
        id: LessonId::TlsTrustAndCertificates,
        level: LessonLevel::Intermediate,
        title: "TLS Trust and Certificates",
        summary: "Separate certificate parsing from validity, hostname, and trust checks.",
        objectives: &[
            "Identify common certificate validation checks.",
            "Explain why readable certificate fields alone do not prove trust.",
        ],
        content: "A TLS certificate contains identity and validity information. A client normally validates the certificate chain to a configured trust anchor, checks the validity period, and verifies that the requested hostname matches an identity such as a Subject Alternative Name. Parsing only decodes certificate fields. It is not equivalent to chain validation or a guarantee that the server is safe.",
        questions: TLS_QUESTIONS,
    },
    Lesson {
        id: LessonId::WebSecurityHeaders,
        level: LessonLevel::Intermediate,
        title: "Web Security Headers",
        summary: "Understand browser security headers as defense-in-depth controls.",
        objectives: &[
            "Describe the purpose of common security response headers.",
            "Report missing headers without overstating their impact.",
        ],
        content: "Response headers can guide browser behavior. Content-Security-Policy can restrict content sources; Strict-Transport-Security can request HTTPS-only access after a valid HTTPS response; X-Content-Type-Options can reduce MIME-sniffing ambiguity. A header's effectiveness depends on its value and deployment. Its absence is a scoped configuration observation, not proof of compromise.",
        questions: HEADERS_QUESTIONS,
    },
    Lesson {
        id: LessonId::AuthenticationAndAuthorization,
        level: LessonLevel::Intermediate,
        title: "Authentication and Authorization",
        summary: "Distinguish identity checks from permission checks and session handling.",
        objectives: &[
            "Distinguish authentication from authorization.",
            "Recognize defensive session-management principles.",
        ],
        content: "Authentication verifies an identity; authorization decides which actions that identity may perform. Applications should check authorization on every protected operation and default to denying unapproved access. Session tokens should be unpredictable, protected in transit, scoped appropriately, and invalidated when no longer needed. This lesson does not request, collect, or test credentials.",
        questions: AUTH_QUESTIONS,
    },
    Lesson {
        id: LessonId::SecureConfigurationReview,
        level: LessonLevel::Advanced,
        title: "Secure Configuration Review",
        summary: "Review synthetic configuration evidence using least exposure and safe handling.",
        objectives: &[
            "Apply least exposure when reviewing service configuration.",
            "Handle suspected secrets without using or redistributing them.",
        ],
        content: "A defensive configuration review compares documented settings with an approved baseline. Prefer disabling unused services and binding necessary services only to required interfaces. Treat secret-like values in sample files as sensitive: do not copy, test, or publish them. Report their location through an approved channel, and rotate a real secret only with the owner's authorization.",
        questions: CONFIG_QUESTIONS,
    },
    Lesson {
        id: LessonId::DefensiveIncidentAnalysis,
        level: LessonLevel::Advanced,
        title: "Defensive Incident Analysis",
        summary: "Practice evidence preservation and careful interpretation with synthetic events.",
        objectives: &[
            "Build a traceable timeline from synthetic observations.",
            "Keep conclusions proportional to the evidence available.",
        ],
        content: "For a defensive review, preserve relevant records, note their sources and times, and correlate them with approved monitoring data. A sequence of failed sign-ins may warrant investigation but does not by itself prove account compromise or intent. Follow the organization's incident process; do not alter or delete evidence to make an alert disappear.",
        questions: INCIDENT_QUESTIONS,
    },
    Lesson {
        id: LessonId::RiskAndEvidence,
        level: LessonLevel::Advanced,
        title: "Risk, Evidence, and Limits",
        summary: "Communicate findings with explicit scope, evidence, and uncertainty.",
        objectives: &[
            "Write conclusions that match the checks actually performed.",
            "Represent unavailable checks as limitations rather than passes.",
        ],
        content: "A reliable security conclusion identifies the target and scope, the observation, the supporting evidence, and any limitations. A passed check does not prove that all other controls are effective. If a check could not run, mark it not assessed and state why. Do not invent a result or generalize a narrow observation into a claim about the whole system.",
        questions: EVIDENCE_QUESTIONS,
    },
];

pub fn catalog() -> &'static [Lesson] {
    LESSONS
}

pub fn parse_lesson_id(value: &str) -> Result<LessonId> {
    value
        .parse()
        .map_err(|_| SilberError::Validation("unknown Learning Lab lesson ID".to_string()))
}

pub fn lesson_by_id(id: LessonId) -> &'static Lesson {
    LESSONS
        .iter()
        .find(|lesson| lesson.id == id)
        .expect("every stable lesson ID has a built-in catalog entry")
}

pub fn lesson_by_id_str(value: &str) -> Result<&'static Lesson> {
    validate_catalog()?;
    Ok(lesson_by_id(parse_lesson_id(value)?))
}

pub fn lesson_overviews() -> Result<Vec<LessonOverview>> {
    validate_catalog()?;
    Ok(LESSONS
        .iter()
        .map(|lesson| LessonOverview {
            id: lesson.id,
            level: lesson.level,
            title: lesson.title,
            summary: lesson.summary,
        })
        .collect())
}

pub fn recommended_lessons(completed: &[LessonId]) -> Result<Vec<&'static Lesson>> {
    validate_catalog()?;
    let recommended_level = LessonLevel::progression_order()
        .iter()
        .copied()
        .find(|level| {
            LESSONS
                .iter()
                .any(|lesson| lesson.level == *level && !completed.contains(&lesson.id))
        });
    Ok(recommended_level
        .map(|level| {
            LESSONS
                .iter()
                .filter(|lesson| lesson.level == level && !completed.contains(&lesson.id))
                .collect()
        })
        .unwrap_or_default())
}

pub fn grade_quiz(id: LessonId, answers: &[usize]) -> Result<QuizResult> {
    validate_catalog()?;
    let lesson = lesson_by_id(id);
    validate_lesson(lesson)?;
    if lesson.questions.is_empty() {
        return Err(SilberError::Validation(
            "quiz must contain at least one question".to_string(),
        ));
    }
    if answers.len() != lesson.questions.len() {
        return Err(SilberError::Validation(format!(
            "quiz requires exactly {} answers",
            lesson.questions.len()
        )));
    }
    for (index, (answer, question)) in answers.iter().zip(lesson.questions).enumerate() {
        if *answer >= question.choices.len() {
            return Err(SilberError::Validation(format!(
                "answer {} is outside the available choices",
                index + 1
            )));
        }
    }

    let feedback: Vec<_> = lesson
        .questions
        .iter()
        .zip(answers)
        .map(|(question, answer)| QuizFeedback {
            question: question.prompt,
            correct: *answer == question.correct_choice,
            correct_choice: question.choices[question.correct_choice],
            explanation: question.explanation,
        })
        .collect();
    let correct_count = feedback.iter().filter(|item| item.correct).count();
    let total_questions = feedback.len();
    let score_percent = ((correct_count * 100 + total_questions / 2) / total_questions) as u8;
    Ok(QuizResult {
        score_percent,
        correct_count,
        total_questions,
        feedback,
    })
}

fn validate_lesson(lesson: &Lesson) -> Result<()> {
    if lesson.title.trim().is_empty()
        || lesson.summary.trim().is_empty()
        || lesson.content.trim().is_empty()
        || lesson.objectives.is_empty()
        || lesson.objectives.len() > 8
        || lesson
            .objectives
            .iter()
            .any(|objective| objective.trim().is_empty())
        || lesson.questions.len() < 2
        || lesson.questions.len() > 10
    {
        return Err(SilberError::Validation(
            "lesson metadata or content is incomplete or exceeds limits".to_string(),
        ));
    }
    for question in lesson.questions {
        if question.prompt.trim().is_empty()
            || question.explanation.trim().is_empty()
            || !(2..=6).contains(&question.choices.len())
            || question.correct_choice >= question.choices.len()
            || question
                .choices
                .iter()
                .any(|choice| choice.trim().is_empty())
        {
            return Err(SilberError::Validation(
                "lesson quiz question is incomplete or invalid".to_string(),
            ));
        }
    }
    let first_answer_position = lesson.questions[0].correct_choice;
    if lesson
        .questions
        .iter()
        .all(|question| question.correct_choice == first_answer_position)
    {
        return Err(SilberError::Validation(
            "lesson quiz answer positions must vary".to_string(),
        ));
    }
    Ok(())
}

pub fn validate_catalog() -> Result<()> {
    if LESSONS.len() != LessonId::all().len() {
        return Err(SilberError::Validation(
            "catalog lesson count does not match the stable ID set".to_string(),
        ));
    }
    for (index, lesson) in LESSONS.iter().enumerate() {
        validate_lesson(lesson)?;
        if !LessonId::all().contains(&lesson.id)
            || LESSONS[..index]
                .iter()
                .any(|previous| previous.id == lesson.id)
        {
            return Err(SilberError::Validation(
                "catalog contains an unknown or duplicate lesson ID".to_string(),
            ));
        }
    }
    for level in LessonLevel::progression_order() {
        if LESSONS
            .iter()
            .filter(|lesson| lesson.level == *level)
            .count()
            < 2
        {
            return Err(SilberError::Validation(
                "each difficulty level must have at least two lessons".to_string(),
            ));
        }
    }
    Ok(())
}

pub struct LearningLabModule;

impl SecurityModule for LearningLabModule {
    fn descriptor(&self) -> ModuleDescriptor {
        ModuleDescriptor {
            id: ModuleId::LearningLab,
            name: "Security Learning Lab",
            summary: "Offline defensive lessons, quizzes, and learning progress",
            status: ModuleStatus::Ready,
        }
    }

    fn execute(&self, _target: &str) -> Result<String> {
        validate_catalog()?;
        let report = LabReport {
            generated_at: Utc::now().to_rfc3339(),
            lessons: lesson_overviews()?,
        };
        serde_json::to_string_pretty(&report)
            .map_err(|error| SilberError::Config(format!("{error}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_has_unique_stable_ids_and_at_least_two_lessons_per_level() {
        validate_catalog().expect("built-in lesson catalog is valid");
        assert_eq!(catalog().len(), 9);
        let answer_positions: std::collections::HashSet<_> = catalog()
            .iter()
            .flat_map(|lesson| lesson.questions())
            .map(|question| question.correct_choice)
            .collect();
        assert!(answer_positions.len() > 1);
        for id in LessonId::all() {
            let lesson = lesson_by_id(*id);
            assert_eq!(lesson.id(), *id);
            assert!(!lesson.questions().is_empty());
            let lesson_answer_positions: std::collections::HashSet<_> = lesson
                .questions()
                .iter()
                .map(|question| question.correct_choice)
                .collect();
            assert!(
                lesson_answer_positions.len() > 1,
                "quiz answer positions vary for {}",
                lesson.id()
            );
            let answers: Vec<_> = lesson
                .questions()
                .iter()
                .map(|question| question.correct_choice)
                .collect();
            assert_eq!(
                grade_quiz(lesson.id(), &answers)
                    .expect("catalog quiz grades")
                    .score_percent,
                100
            );
        }
        assert_eq!(
            catalog()
                .iter()
                .filter(|lesson| lesson.level() == LessonLevel::Beginner)
                .count(),
            3
        );
        assert_eq!(
            catalog()
                .iter()
                .filter(|lesson| lesson.level() == LessonLevel::Intermediate)
                .count(),
            3
        );
        assert_eq!(
            catalog()
                .iter()
                .filter(|lesson| lesson.level() == LessonLevel::Advanced)
                .count(),
            3
        );
    }

    #[test]
    fn invalid_lesson_and_quiz_data_are_rejected() {
        let invalid_lesson = Lesson {
            id: LessonId::NetworkingBasics,
            level: LessonLevel::Beginner,
            title: " ",
            summary: "summary",
            objectives: &["objective"],
            content: "content",
            questions: NETWORKING_QUESTIONS,
        };
        assert!(validate_lesson(&invalid_lesson).is_err());

        static INVALID_QUESTION: &[QuizQuestion] = &[QuizQuestion {
            prompt: "Question?",
            choices: &["Only one choice"],
            correct_choice: 1,
            explanation: "Explanation.",
        }];
        let invalid_quiz = Lesson {
            id: LessonId::NetworkingBasics,
            level: LessonLevel::Beginner,
            title: "Title",
            summary: "Summary",
            objectives: &["Objective"],
            content: "Content",
            questions: INVALID_QUESTION,
        };
        assert!(validate_lesson(&invalid_quiz).is_err());

        static UNIFORM_QUESTIONS: &[QuizQuestion] = &[
            QuizQuestion {
                prompt: "First question?",
                choices: &["Correct", "Incorrect"],
                correct_choice: 0,
                explanation: "First explanation.",
            },
            QuizQuestion {
                prompt: "Second question?",
                choices: &["Correct", "Incorrect"],
                correct_choice: 0,
                explanation: "Second explanation.",
            },
        ];
        let uniform_quiz = Lesson {
            id: LessonId::NetworkingBasics,
            level: LessonLevel::Beginner,
            title: "Title",
            summary: "Summary",
            objectives: &["Objective"],
            content: "Content",
            questions: UNIFORM_QUESTIONS,
        };
        assert!(validate_lesson(&uniform_quiz).is_err());
    }

    #[test]
    fn quiz_grading_returns_feedback_only_after_complete_valid_submission() {
        let result = grade_quiz(LessonId::NetworkingBasics, &[0, 1]).expect("valid answers");
        assert_eq!(result.correct_count, 2);
        assert_eq!(result.total_questions, 2);
        assert_eq!(result.score_percent, 100);
        assert!(result.feedback.iter().all(|feedback| feedback.correct));
        assert!(!result.feedback[0].correct_choice.is_empty());

        let partial = grade_quiz(LessonId::NetworkingBasics, &[0, 0]).expect("valid answers");
        assert_eq!(partial.correct_count, 1);
        assert_eq!(partial.score_percent, 50);
        assert!(!partial.feedback[1].correct);

        assert!(grade_quiz(LessonId::NetworkingBasics, &[0]).is_err());
        assert!(grade_quiz(LessonId::NetworkingBasics, &[0, 9]).is_err());
    }

    #[test]
    fn answer_keys_are_absent_from_catalog_and_module_responses() {
        let report = LearningLabModule
            .execute("")
            .expect("offline catalog response");
        assert!(!report.contains("correct_choice"));
        assert!(!report.contains("choices"));
        assert!(!report.contains("explanation"));
        assert!(!report.contains("IP address used to route packets"));

        let overview =
            serde_json::to_string(&lesson_overviews().expect("validated catalog overview"))
                .expect("overview serializes");
        assert!(!overview.contains("correct_choice"));
        assert!(!overview.contains("explanation"));
    }

    #[test]
    fn progression_is_advisory_and_recommends_the_lowest_incomplete_level() {
        let first = recommended_lessons(&[]).expect("initial recommendations");
        assert_eq!(first.len(), 3);
        assert!(first
            .iter()
            .all(|lesson| lesson.level() == LessonLevel::Beginner));

        let beginner_ids: Vec<_> = first.iter().map(|lesson| lesson.id()).collect();
        let next = recommended_lessons(&beginner_ids).expect("next-level recommendations");
        assert_eq!(next.len(), 3);
        assert!(next
            .iter()
            .all(|lesson| lesson.level() == LessonLevel::Intermediate));
        assert_eq!(catalog().len(), 9, "all lessons remain accessible");
    }

    #[test]
    fn lesson_id_parser_rejects_unknown_ids() {
        assert_eq!(
            parse_lesson_id("dns-fundamentals").expect("known ID"),
            LessonId::DnsFundamentals
        );
        assert!(parse_lesson_id("../../unknown").is_err());
    }
}
