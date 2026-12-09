using System.Text.Json;
using System.Text.Json.Serialization;
using ClashTrafficMarker.Mihomo;

namespace ClashTrafficMarker.Output;

public static class RuntimeJsonExporter
{
    public static void Write(MihomoRuntimeState state, string outputPath)
    {
        string fullPath = Path.GetFullPath(outputPath);
        string? directory = Path.GetDirectoryName(fullPath);

        if (!string.IsNullOrEmpty(directory))
            Directory.CreateDirectory(directory);

        JsonSerializerOptions options = new()
        {
            WriteIndented = true,
            DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
        };

        string json = JsonSerializer.Serialize(state, options);
        string tempPath = fullPath + ".tmp";

        File.WriteAllText(tempPath, json);
        File.Move(tempPath, fullPath, overwrite: true);
    }
}
