using System.Text.Json;
using System.Text.Json.Serialization;
using ClashTrafficMarker.Models;

namespace ClashTrafficMarker.Output;

public static class JsonExporter
{
    public static void Write(ScanResult result, string outputPath)
    {
        string? directory = Path.GetDirectoryName(Path.GetFullPath(outputPath));
        if (!string.IsNullOrEmpty(directory))
            Directory.CreateDirectory(directory);

        JsonSerializerOptions options = new()
        {
            WriteIndented = true,
            DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
        };

        string json = JsonSerializer.Serialize(result, options);
        string tempPath = outputPath + ".tmp";

        File.WriteAllText(tempPath, json);
        File.Move(tempPath, outputPath, overwrite: true);
    }
}
