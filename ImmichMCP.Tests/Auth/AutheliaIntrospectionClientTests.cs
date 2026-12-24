using System.Net;
using FluentAssertions;
using RichardSzalay.MockHttp;
using ImmichMCP.Tests.Fixtures;

namespace ImmichMCP.Tests.Auth;

public class AutheliaIntrospectionClientTests
{
    [Fact]
    public async Task IsTokenActiveAsync_ActiveTokenResponse_ReturnsTrue()
    {
        var (client, handler) = MockIntrospectionClientFactory.CreateMockClient();
        handler.When(HttpMethod.Post, "https://authelia.example.com/api/oidc/introspection")
            .Respond("application/json", """{"active": true, "client_id": "immich-mcp", "sub": "user-1", "scope": "openid profile"}""");

        var active = await client.IsTokenActiveAsync("some.jwt.token", CancellationToken.None);

        active.Should().BeTrue();
    }

    [Fact]
    public async Task IsTokenActiveAsync_InactiveTokenResponse_ReturnsFalse()
    {
        var (client, handler) = MockIntrospectionClientFactory.CreateMockClient();
        handler.When(HttpMethod.Post, "*/introspection")
            .Respond("application/json", """{"active": false}""");

        var active = await client.IsTokenActiveAsync("expired.jwt.token", CancellationToken.None);

        active.Should().BeFalse();
    }

    [Fact]
    public async Task IsTokenActiveAsync_NonSuccessStatusCode_ReturnsFalse()
    {
        var (client, handler) = MockIntrospectionClientFactory.CreateMockClient();
        handler.When(HttpMethod.Post, "*/introspection")
            .Respond(HttpStatusCode.Unauthorized);

        var active = await client.IsTokenActiveAsync("some.jwt.token", CancellationToken.None);

        active.Should().BeFalse();
    }

    [Fact]
    public async Task IsTokenActiveAsync_HttpRequestFails_ReturnsFalse()
    {
        var (client, handler) = MockIntrospectionClientFactory.CreateMockClient();
        handler.When(HttpMethod.Post, "*/introspection")
            .Throw(new HttpRequestException("connection refused"));

        var active = await client.IsTokenActiveAsync("some.jwt.token", CancellationToken.None);

        active.Should().BeFalse();
    }

    [Fact]
    public async Task IsTokenActiveAsync_NotConfigured_ReturnsFalseWithoutCallingIntrospection()
    {
        var (client, handler) = MockIntrospectionClientFactory.CreateMockClient(clientSecret: "");
        var mockedRequest = handler.When(HttpMethod.Post, "*/introspection")
            .Respond("application/json", """{"active": true}""");

        var active = await client.IsTokenActiveAsync("some.jwt.token", CancellationToken.None);

        active.Should().BeFalse();
        handler.GetMatchCount(mockedRequest).Should().Be(0);
    }

    [Fact]
    public async Task IsTokenActiveAsync_SendsClientCredentialsAsBasicAuth()
    {
        var (client, handler) = MockIntrospectionClientFactory.CreateMockClient(clientId: "immich-mcp", clientSecret: "s3cr3t");
        var expectedAuth = Convert.ToBase64String(System.Text.Encoding.ASCII.GetBytes("immich-mcp:s3cr3t"));
        handler.When(HttpMethod.Post, "*/introspection")
            .With(request => request.Headers.Authorization != null
                              && request.Headers.Authorization.Scheme == "Basic"
                              && request.Headers.Authorization.Parameter == expectedAuth)
            .Respond("application/json", """{"active": true, "client_id": "immich-mcp"}""");

        var active = await client.IsTokenActiveAsync("some.jwt.token", CancellationToken.None);

        active.Should().BeTrue();
    }

    [Theory]
    [InlineData("""{"active": true, "client_id": "immich-mcp"}""")]
    [InlineData("""{"active": true, "client_id": "immich-mcp", "token_use": "access_token"}""")]
    public async Task IsTokenActiveAsync_OwnClient_ReturnsTrue(string body)
    {
        var (client, handler) = MockIntrospectionClientFactory.CreateMockClient();
        handler.When(HttpMethod.Post, "*/introspection")
            .WithFormData("token_type_hint", "access_token")
            .Respond("application/json", body);

        var active = await client.IsTokenActiveAsync("authelia_at_token", CancellationToken.None);

        active.Should().BeTrue();
    }

    [Theory]
    [InlineData("""{"active": true, "client_id": "other-app"}""")]
    [InlineData("""{"active": true, "client_id": "IMMICH-MCP"}""")]
    [InlineData("""{"active": true}""")]
    [InlineData("""{"active": true, "client_id": ""}""")]
    [InlineData("""{"active": true, "client_id": ["immich-mcp"]}""")]
    [InlineData("""{"active": false, "client_id": "immich-mcp"}""")]
    [InlineData("""{"active": "true", "client_id": "immich-mcp"}""")]
    [InlineData("""{"active": true, "client_id": "immich-mcp", "token_use": "refresh_token"}""")]
    [InlineData("""["active"]""")]
    public async Task IsTokenActiveAsync_UnacceptableResponse_ReturnsFalse(string body)
    {
        var (client, handler) = MockIntrospectionClientFactory.CreateMockClient();
        handler.When(HttpMethod.Post, "*/introspection")
            .Respond("application/json", body);

        var active = await client.IsTokenActiveAsync("some.jwt.token", CancellationToken.None);

        active.Should().BeFalse();
    }

    [Theory]
    [InlineData(HttpStatusCode.InternalServerError)]
    [InlineData(HttpStatusCode.Created)]
    public async Task IsTokenActiveAsync_StatusOtherThan200_ReturnsFalseDespiteValidBody(HttpStatusCode status)
    {
        var (client, handler) = MockIntrospectionClientFactory.CreateMockClient();
        handler.When(HttpMethod.Post, "*/introspection")
            .Respond(status, "application/json", """{"active": true, "client_id": "immich-mcp"}""");

        var active = await client.IsTokenActiveAsync("some.jwt.token", CancellationToken.None);

        active.Should().BeFalse();
    }

    [Theory]
    [InlineData("authelia_rt_token")]
    [InlineData("authelia_ac_token")]
    public async Task IsTokenActiveAsync_NonAccessTokenPrefix_ReturnsFalseWithoutCallingIntrospection(string token)
    {
        var (client, handler) = MockIntrospectionClientFactory.CreateMockClient();
        var mockedRequest = handler.When(HttpMethod.Post, "*/introspection")
            .Respond("application/json", """{"active": true, "client_id": "immich-mcp"}""");

        var active = await client.IsTokenActiveAsync(token, CancellationToken.None);

        active.Should().BeFalse();
        handler.GetMatchCount(mockedRequest).Should().Be(0);
    }

    [Theory]
    [InlineData("", "immich-mcp", true)]
    [InlineData(" , ", "immich-mcp", true)]
    [InlineData(" app-a, app-b,,", "app-b", true)]
    [InlineData("app-a,app-b", "immich-mcp", false)]
    public async Task IsTokenActiveAsync_AllowList_ReplacesOwnClientWhenItNamesAnId(string allowed, string clientId, bool expected)
    {
        var (client, handler) = MockIntrospectionClientFactory.CreateMockClient(allowedClientIds: allowed);
        handler.When(HttpMethod.Post, "*/introspection")
            .Respond("application/json", $$"""{"active": true, "client_id": "{{clientId}}"}""");

        var active = await client.IsTokenActiveAsync("some.jwt.token", CancellationToken.None);

        active.Should().Be(expected);
    }
}
