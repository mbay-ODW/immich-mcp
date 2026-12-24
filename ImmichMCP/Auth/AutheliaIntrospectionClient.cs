using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Options;
using ImmichMCP.Configuration;

namespace ImmichMCP.Auth;

/// <summary>
/// Validates MCP bearer tokens against Authelia's OAuth2 token introspection endpoint (RFC 7662).
/// </summary>
public class AutheliaIntrospectionClient
{
    // Refresh tokens and authorization codes are never access tokens; they are not even sent to the issuer.
    private static readonly string[] NonAccessTokenPrefixes = { "authelia_rt_", "authelia_ac_" };

    private readonly HttpClient _http;
    private readonly OidcOptions _options;
    private readonly ILogger<AutheliaIntrospectionClient> _logger;

    public AutheliaIntrospectionClient(HttpClient http, IOptions<OidcOptions> options, ILogger<AutheliaIntrospectionClient> logger)
    {
        _http = http;
        _options = options.Value;
        _logger = logger;
    }

    public async Task<bool> IsTokenActiveAsync(string token, CancellationToken cancellationToken)
    {
        if (!_options.IsConfigured)
        {
            _logger.LogWarning("[auth] OIDC introspection not fully configured (url/client_id/client_secret) - denying bearer token");
            return false;
        }

        if (NonAccessTokenPrefixes.Any(prefix => token.StartsWith(prefix, StringComparison.Ordinal)))
        {
            _logger.LogInformation("[auth] deny: not an access token (refresh token or authorization code)");
            return false;
        }

        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, _options.IntrospectionUrl)
            {
                Content = new FormUrlEncodedContent(new Dictionary<string, string>
                {
                    ["token"] = token,
                    ["token_type_hint"] = "access_token"
                })
            };
            var basicAuth = Convert.ToBase64String(Encoding.ASCII.GetBytes($"{_options.ClientId}:{_options.ClientSecret}"));
            request.Headers.Authorization = new AuthenticationHeaderValue("Basic", basicAuth);

            using var response = await _http.SendAsync(request, cancellationToken);
            if (response.StatusCode != HttpStatusCode.OK)
            {
                _logger.LogWarning("[auth] introspection returned HTTP {Status}", (int)response.StatusCode);
                return false;
            }

            await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
            using var doc = await JsonDocument.ParseAsync(stream, cancellationToken: cancellationToken);
            var denial = FindDenialReason(doc.RootElement);

            if (denial != null)
            {
                _logger.LogInformation("[auth] introspection: {Reason}", denial);
            }

            return denial == null;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "[auth] introspection request failed");
            return false;
        }
    }

    /// <summary>
    /// Returns why the introspection response must be denied, or null if the token is accepted.
    /// <c>active</c> only says the issuer knows the token; <c>client_id</c> binds it to this server.
    /// </summary>
    private string? FindDenialReason(JsonElement root)
    {
        if (root.ValueKind != JsonValueKind.Object)
        {
            return "malformed response";
        }

        if (!root.TryGetProperty("active", out var active) || active.ValueKind != JsonValueKind.True)
        {
            return "token not active";
        }

        if (root.TryGetProperty("token_use", out var tokenUse) && tokenUse.ValueKind != JsonValueKind.Null
            && !(tokenUse.ValueKind == JsonValueKind.String && tokenUse.GetString() is "access_token" or "access"))
        {
            return "not an access token";
        }

        var clientId = root.TryGetProperty("client_id", out var clientIdProp) && clientIdProp.ValueKind == JsonValueKind.String
            ? clientIdProp.GetString()
            : null;

        if (string.IsNullOrEmpty(clientId))
        {
            return "no client_id in response";
        }

        return _options.GetAllowedClientIds().Contains(clientId) ? null : $"foreign client '{clientId}'";
    }
}
