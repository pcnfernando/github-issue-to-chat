import ballerina/crypto;
import ballerina/http;
import ballerina/log;

// Full Google Chat incoming-webhook URL (set as a secret in the platform).
configurable string googleChatWebhookUrl = ?;

// Optional: GitHub webhook secret. If set, incoming requests are verified.
configurable string githubWebhookSecret = "";

type Issue record {
    int number;
    string title;
    string html_url;
    record {string login;} user;
};

type IssuesEvent record {
    string action;
    Issue issue;
    record {string full_name;} repository;
};

listener http:Listener webhookListener = new (8090);

service / on webhookListener {

    resource function post github(http:Request req)
            returns http:Ok|http:Unauthorized|http:InternalServerError {
        do {
            byte[] body = check req.getBinaryPayload();

            // Verify the GitHub HMAC signature when a secret is configured.
            if githubWebhookSecret != "" {
                string signature = check req.getHeader("X-Hub-Signature-256");
                byte[] hmac = check crypto:hmacSha256(body, githubWebhookSecret.toBytes());
                if "sha256=" + hmac.toBase16() != signature {
                    log:printWarn("Rejected webhook request: invalid signature");
                    return <http:Unauthorized>{body: "invalid signature"};
                }
            }

            // Only handle 'issues' events; acknowledge everything else.
            string event = check req.getHeader("X-GitHub-Event");
            if event != "issues" {
                return http:OK;
            }

            string bodyText = check string:fromBytes(body);
            json payload = check bodyText.fromJsonString();
            IssuesEvent issuesEvent = check payload.cloneWithType();

            // Notify only when a new issue is created.
            if issuesEvent.action != "opened" {
                return http:OK;
            }

            string message = string `🆕 New issue #${issuesEvent.issue.number} in ${issuesEvent.repository.full_name}
*${issuesEvent.issue.title}*
Opened by ${issuesEvent.issue.user.login}
${issuesEvent.issue.html_url}`;

            check sendToGoogleChat(message);
            log:printInfo(string `Notified Google Chat: issue #${issuesEvent.issue.number} in ${issuesEvent.repository.full_name}`);
            return http:OK;
        } on fail error e {
            log:printError("Failed to process GitHub webhook", e);
            return <http:InternalServerError>{body: e.message()};
        }
    }
}

function sendToGoogleChat(string text) returns error? {
    [string, string] [baseUrl, path] = check splitUrl(googleChatWebhookUrl);
    http:Client chatClient = check new (baseUrl);
    http:Response res = check chatClient->post(path, {"text": text});
    if res.statusCode != 200 {
        return error(string `Google Chat webhook returned status ${res.statusCode}`);
    }
}

// Splits a full URL into [scheme://host, /path?query] so query params survive.
function splitUrl(string url) returns [string, string]|error {
    int? schemeIdx = url.indexOf("://");
    if schemeIdx is () {
        return error("Invalid webhook URL (missing scheme): " + url);
    }
    int? pathIdx = url.indexOf("/", schemeIdx + 3);
    if pathIdx is () {
        return error("Invalid webhook URL (missing path): " + url);
    }
    return [url.substring(0, pathIdx), url.substring(pathIdx)];
}
