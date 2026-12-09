using System.Net.Http.Headers;
using System.Text.Json;

namespace ClashTrafficMarker.Mihomo;

public sealed class MihomoApiClient : IDisposable
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    private readonly HttpClient _httpClient;
    private readonly string _controller;

    public MihomoApiClient(string controller, string secret)
    {
        if (!Uri.TryCreate(controller, UriKind.Absolute, out Uri? uri) ||
            (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
        {
            throw new ArgumentException("Controller 必须是完整的 HTTP/HTTPS URL。", nameof(controller));
        }

        _controller = controller.TrimEnd('/');
        _httpClient = new HttpClient
        {
            Timeout = TimeSpan.FromSeconds(15)
        };

        if (!string.IsNullOrWhiteSpace(secret))
        {
            _httpClient.DefaultRequestHeaders.Authorization =
                new AuthenticationHeaderValue("Bearer", secret);
        }

        _httpClient.DefaultRequestHeaders.Accept.Add(
            new MediaTypeWithQualityHeaderValue("application/json"));
    }

    public async Task<MihomoRuntimeState> CollectRuntimeStateAsync(
        CancellationToken cancellationToken = default)
    {
        MihomoVersionResponse version =
            await GetAsync<MihomoVersionResponse>("/version", cancellationToken);

        MihomoProxiesResponse proxies =
            await GetAsync<MihomoProxiesResponse>("/proxies", cancellationToken);

        MihomoConnectionsResponse connections =
            await GetAsync<MihomoConnectionsResponse>("/connections", cancellationToken);

        MihomoRuntimeState state = new()
        {
            CollectedAt = DateTimeOffset.Now,
            Controller = _controller,
            MihomoVersion = version.Version,
            ProxyCount = proxies.Proxies.Count,
            ConnectionCount = connections.Connections.Count,
            UploadTotal = connections.UploadTotal,
            DownloadTotal = connections.DownloadTotal,
            Proxies = proxies.Proxies,
            Connections = connections.Connections
        };

        return state;
    }

    private async Task<T> GetAsync<T>(
        string path, CancellationToken cancellationToken)
    {
        using HttpResponseMessage response = await _httpClient.GetAsync(
            _controller + path, cancellationToken);

        response.EnsureSuccessStatusCode();

        await using Stream stream =
            await response.Content.ReadAsStreamAsync(cancellationToken);

        T? result = await JsonSerializer.DeserializeAsync<T>(
            stream, JsonOptions, cancellationToken);

        if (result == null)
            throw new InvalidOperationException($"Mihomo API 返回空响应: {path}");

        return result;
    }

    public void Dispose()
    {
        _httpClient.Dispose();
    }
}
