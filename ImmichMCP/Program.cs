using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;
using ImmichMCP.Auth;
using ImmichMCP.Client;
using ImmichMCP.Configuration;
using ImmichMCP.Services;
using ImmichMCP.Tools.Gateway;
using Polly;
using Polly.Extensions.Http;

var useStdio = args.Contains("--stdio");

if (useStdio)
{
    // stdio transport for local usage (Claude Desktop)
    var builder = Host.CreateApplicationBuilder(args);

    ConfigureServices(builder.Services, builder.Configuration);

    builder.Logging.AddConsole(options =>
    {
        options.LogToStandardErrorThreshold = LogLevel.Trace;
    });

    builder.Services
        .AddMcpServer(options => ConfigureMcpCapabilities(options, builder.Configuration))
        .WithStdioServerTransport()
        .ConfigureTools(UseToolGateway(builder.Configuration));

    await builder.Build().RunAsync();
}
else
{
    // HTTP transport for remote usage
    var builder = WebApplication.CreateBuilder(args);

    ConfigureServices(builder.Services, builder.Configuration);

    builder.Services
        .AddMcpServer(options => ConfigureMcpCapabilities(options, builder.Configuration))
        // static hat keinen Sitzungszustand und laeuft zustandslos (bedient 2026-07-28 und aeltere Clients).
        // gateway merkt sich freigeschaltete Tools je Mcp-Session-Id und braucht deshalb Sitzungen; das SDK
        // beantwortet damit nur noch den initialize-Handshake bis 2025-11-25 und lehnt 2026-07-28 ab.
        .WithHttpTransport(options => options.Stateless = !UseToolGateway(builder.Configuration))
        .ConfigureTools(UseToolGateway(builder.Configuration));

    var app = builder.Build();

    var port = app.Configuration.GetValue<int?>("Mcp:Port")
               ?? (Environment.GetEnvironmentVariable("MCP_PORT") is string portStr && int.TryParse(portStr, out var p) ? p : 5000);

    app.UseMiddleware<OidcAuthMiddleware>();

    app.MapGet("/.well-known/oauth-protected-resource", (IOptions<OidcOptions> oidcOptions, HttpRequest request) =>
    {
        var options = oidcOptions.Value;
        var resource = !string.IsNullOrEmpty(options.PublicUrl) ? options.PublicUrl : $"{request.Scheme}://{request.Host}";

        return Results.Json(new
        {
            resource,
            authorization_servers = string.IsNullOrEmpty(options.Issuer) ? Array.Empty<string>() : new[] { options.Issuer },
            bearer_methods_supported = new[] { "header" },
            scopes_supported = new[] { "openid", "profile", "email" }
        });
    });

    app.MapGet("/.well-known/oauth-authorization-server", async (
        IOptions<OidcOptions> oidcOptions,
        IHttpClientFactory httpClientFactory,
        ILogger<Program> logger) =>
    {
        var options = oidcOptions.Value;

        if (!string.IsNullOrEmpty(options.Issuer))
        {
            try
            {
                using var client = httpClientFactory.CreateClient();
                var upstream = await client.GetAsync($"{options.Issuer.TrimEnd('/')}/.well-known/oauth-authorization-server");
                if (upstream.IsSuccessStatusCode)
                {
                    var body = await upstream.Content.ReadAsStringAsync();
                    return Results.Content(body, "application/json");
                }
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "[discovery] failed to fetch upstream OAuth discovery document from issuer");
            }
        }

        return Results.Json(new
        {
            issuer = options.Issuer,
            authorization_endpoint = $"{options.Issuer}/api/oidc/authorization",
            token_endpoint = $"{options.Issuer}/api/oidc/token",
            jwks_uri = $"{options.Issuer}/jwks.json",
            introspection_endpoint = $"{options.Issuer}/api/oidc/introspection",
            response_types_supported = new[] { "code" },
            grant_types_supported = new[] { "authorization_code", "refresh_token" },
            code_challenge_methods_supported = new[] { "S256" },
            scopes_supported = new[] { "openid", "profile", "email" }
        });
    });

    app.MapMcp("/mcp");

    // Out-of-band upload endpoint
    app.MapPost("/upload/{sessionId}", async (
        string sessionId,
        HttpRequest request,
        UploadSessionService uploadService,
        ImmichClient immichClient,
        ILogger<Program> logger) =>
    {
        var session = uploadService.GetSession(sessionId);

        if (session == null)
        {
            return Results.NotFound(new { error = "Session not found", session_id = sessionId });
        }

        if (session.Status == UploadStatus.Expired)
        {
            return Results.BadRequest(new { error = "Session expired", session_id = sessionId });
        }

        if (session.Status == UploadStatus.Completed)
        {
            return Results.BadRequest(new { error = "Session already completed", asset_id = session.AssetId });
        }

        if (!request.HasFormContentType)
        {
            return Results.BadRequest(new { error = "Expected multipart/form-data" });
        }

        try
        {
            uploadService.UpdateSession(sessionId, s => s.Status = UploadStatus.Uploading);

            var form = await request.ReadFormAsync();
            var file = form.Files.GetFile("file") ?? form.Files.FirstOrDefault();

            if (file == null || file.Length == 0)
            {
                uploadService.UpdateSession(sessionId, s =>
                {
                    s.Status = UploadStatus.Failed;
                    s.Error = "No file provided";
                });
                return Results.BadRequest(new { error = "No file provided in form data. Use field name 'file'." });
            }

            var fileName = session.FileName ?? file.FileName;
            logger.LogInformation("Receiving upload: {FileName} ({Size} bytes) for session {SessionId}",
                fileName, file.Length, sessionId);

            // Read file into memory
            using var memoryStream = new MemoryStream();
            await file.CopyToAsync(memoryStream);
            var fileBytes = memoryStream.ToArray();

            // Upload to Immich
            var asset = await immichClient.UploadAssetAsync(
                fileBytes,
                fileName,
                DateTime.UtcNow,
                session.IsFavorite,
                session.IsArchived
            );

            if (asset == null)
            {
                uploadService.UpdateSession(sessionId, s =>
                {
                    s.Status = UploadStatus.Failed;
                    s.Error = "Failed to upload to Immich";
                });
                return Results.Json(new { error = "Failed to upload asset to Immich" }, statusCode: 502);
            }

            uploadService.UpdateSession(sessionId, s =>
            {
                s.Status = UploadStatus.Completed;
                s.AssetId = asset.Id;
            });

            logger.LogInformation("Upload complete: {FileName} -> asset {AssetId}", fileName, asset.Id);

            return Results.Ok(new
            {
                success = true,
                asset_id = asset.Id,
                original_file_name = asset.OriginalFileName,
                type = asset.Type,
                session_id = sessionId
            });
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Upload failed for session {SessionId}", sessionId);
            uploadService.UpdateSession(sessionId, s =>
            {
                s.Status = UploadStatus.Failed;
                s.Error = ex.Message;
            });
            return Results.Json(new { error = ex.Message, session_id = sessionId }, statusCode: 500);
        }
    }).DisableAntiforgery();

    // Health check endpoint
    app.MapGet("/health", () => Results.Ok(new { status = "healthy", timestamp = DateTime.UtcNow }));

    app.Logger.LogInformation("ImmichMCP server starting on port {Port}", port);
    app.Logger.LogInformation("MCP endpoint available at: http://localhost:{Port}/mcp", port);
    app.Logger.LogInformation("Upload endpoint available at: http://localhost:{Port}/upload/{{sessionId}}", port);

    await app.RunAsync($"http://0.0.0.0:{port}");
}

void ConfigureServices(IServiceCollection services, IConfiguration configuration)
{
    // Configuration
    services.Configure<ImmichOptions>(options =>
    {
        // Environment variables take precedence
        options.BaseUrl = Environment.GetEnvironmentVariable("IMMICH_BASE_URL")
                          ?? Environment.GetEnvironmentVariable("IMMICH_URL")
                          ?? configuration.GetValue<string>("Immich:BaseUrl")
                          ?? throw new InvalidOperationException("IMMICH_BASE_URL is required");

        options.ApiKey = Environment.GetEnvironmentVariable("IMMICH_API_KEY")
                         ?? Environment.GetEnvironmentVariable("IMMICH_TOKEN")
                         ?? configuration.GetValue<string>("Immich:ApiKey")
                         ?? throw new InvalidOperationException("IMMICH_API_KEY is required");

        options.MaxPageSize = Environment.GetEnvironmentVariable("MAX_PAGE_SIZE") is string maxPageStr && int.TryParse(maxPageStr, out var maxPage)
            ? maxPage
            : configuration.GetValue<int?>("Immich:MaxPageSize") ?? 100;

        options.DownloadMode = Environment.GetEnvironmentVariable("DOWNLOAD_MODE")
                               ?? configuration.GetValue<string>("Immich:DownloadMode")
                               ?? "url";

        options.MaxInlineDownloadBytes = Environment.GetEnvironmentVariable("MAX_INLINE_DOWNLOAD_BYTES") is string maxInlineStr && long.TryParse(maxInlineStr, out var maxInline)
            ? maxInline
            : configuration.GetValue<long?>("Immich:MaxInlineDownloadBytes") ?? 25 * 1024 * 1024;
    });

    services.Configure<OidcOptions>(options =>
    {
        options.IntrospectionUrl = Environment.GetEnvironmentVariable("OIDC_INTROSPECTION_URL")
                                    ?? configuration.GetValue<string>("Oidc:IntrospectionUrl") ?? string.Empty;

        options.ClientId = Environment.GetEnvironmentVariable("OIDC_CLIENT_ID")
                            ?? configuration.GetValue<string>("Oidc:ClientId") ?? string.Empty;

        options.ClientSecret = Environment.GetEnvironmentVariable("OIDC_CLIENT_SECRET")
                                ?? configuration.GetValue<string>("Oidc:ClientSecret") ?? string.Empty;

        options.AllowedClientIds = Environment.GetEnvironmentVariable("OIDC_ALLOWED_CLIENT_IDS")
                                    ?? configuration.GetValue<string>("Oidc:AllowedClientIds") ?? string.Empty;

        options.Issuer = Environment.GetEnvironmentVariable("OAUTH_ISSUER")
                          ?? configuration.GetValue<string>("Oidc:Issuer") ?? string.Empty;

        options.PublicUrl = Environment.GetEnvironmentVariable("MCP_PUBLIC_URL")
                             ?? configuration.GetValue<string>("Mcp:PublicUrl") ?? string.Empty;
    });

    services.AddHttpClient<AutheliaIntrospectionClient>(client =>
    {
        client.Timeout = TimeSpan.FromSeconds(5);
    });

    // Configure retry policy for transient errors
    var retryPolicy = HttpPolicyExtensions
        .HandleTransientHttpError()
        .OrResult(msg => msg.StatusCode == System.Net.HttpStatusCode.TooManyRequests)
        .WaitAndRetryAsync(3, retryAttempt => TimeSpan.FromSeconds(Math.Pow(2, retryAttempt)));

    // HttpClient for Immich API
    services.AddHttpClient<ImmichClient>((sp, client) =>
    {
        var options = sp.GetRequiredService<IOptions<ImmichOptions>>().Value;
        client.BaseAddress = new Uri(options.BaseUrl.TrimEnd('/') + "/");
        client.DefaultRequestHeaders.Add("Accept", "application/json");
        client.Timeout = TimeSpan.FromSeconds(120); // Longer timeout for uploads
    })
    .AddHttpMessageHandler<ImmichAuthHandler>()
    .AddPolicyHandler(retryPolicy);

    services.AddTransient<ImmichAuthHandler>();
    services.AddSingleton<UploadSessionService>();

    if (UseToolGateway(configuration))
    {
        services.AddImmichToolGateway();
    }
}

bool UseToolGateway(IConfiguration configuration)
{
    var mode = Environment.GetEnvironmentVariable("IMMICH_TOOL_MODE")
               ?? Environment.GetEnvironmentVariable("MCP_TOOL_MODE")
               ?? configuration.GetValue<string>("Mcp:ToolMode")
               ?? "static";

    return string.Equals(mode, "gateway", StringComparison.OrdinalIgnoreCase)
           || string.Equals(mode, "dynamic", StringComparison.OrdinalIgnoreCase);
}

void ConfigureMcpCapabilities(McpServerOptions options, IConfiguration configuration)
{
    if (!UseToolGateway(configuration))
    {
        return;
    }

    options.Capabilities ??= new ServerCapabilities();
    options.Capabilities.Tools ??= new ToolsCapability();
    options.Capabilities.Tools.ListChanged = true;
}

static class McpServerBuilderToolModeExtensions
{
    public static IMcpServerBuilder ConfigureTools(this IMcpServerBuilder builder, bool useToolGateway)
    {
        return useToolGateway
            ? builder.WithImmichToolGateway()
            : builder.WithToolsFromAssembly();
    }
}
