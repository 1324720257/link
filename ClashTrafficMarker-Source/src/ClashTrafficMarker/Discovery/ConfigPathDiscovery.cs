
namespace ClashTrafficMarker.Discovery;

public sealed class ConfigPathDiscovery
{
    public IReadOnlyList<string> GetCandidateRoots()
    {
        List<string> roots = new();

        string appData = Environment.GetFolderPath(
            Environment.SpecialFolder.ApplicationData);

        string userProfile = Environment.GetFolderPath(
            Environment.SpecialFolder.UserProfile);

        // Clash Verge Rev
        AddProfilesIfExists(
            roots,
            Path.Combine(appData,
                "io.github.clash-verge-rev.clash-verge-rev"));

        // Clash Verge 其他版本
        AddProfilesIfExists(
            roots,
            Path.Combine(appData, "io.github.clash-verge-rev"));

        AddProfilesIfExists(
            roots,
            Path.Combine(appData, "clash-verge"));

        // Mihomo / Clash 用户目录
        AddProfilesIfExists(
            roots,
            Path.Combine(userProfile, ".config", "mihomo"));

        AddProfilesIfExists(
            roots,
            Path.Combine(userProfile, ".config", "clash"));

        // 便携版目录
        AddProfilesIfExists(
            roots,
            Path.Combine(AppContext.BaseDirectory, "data"));

        AddProfilesIfExists(
            roots,
            AppContext.BaseDirectory);

        return roots
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    private static void AddProfilesIfExists(
        List<string> roots, string parentDirectory)
    {
        string profilesDirectory = Path.Combine(
            parentDirectory, "profiles");

        if (Directory.Exists(profilesDirectory))
        {
            roots.Add(Path.GetFullPath(profilesDirectory));
        }
    }
}
