using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using BackendClient.API;
using BackendClient.ServiceModels;
using BackendClient.ServiceModels.PushNotifications;
using BackendClient.Commands.RequestModels;
using BackendClient.Commands.Shared;
using BackendClient.Commands.ResponseModels;
using System.Diagnostics;
using System.Text.RegularExpressions;
using System.Text.Json;
using System.IO;

namespace Samples
{
    internal class ScreenWatchOpenWebUI
    {
        private static string _openWebUIBaseUrl = "http://localhost:3000";
        private static string _openWebUIApiKey = "<OPENWEBUI_API_KEY>"; // Replace with your OpenWebUI API key
        private static string _modelName = "llama3.1:latest";
        private static bool _bypassSSL = false;

        public static void Run()
        {
            var agents = ApiClient.Agent_List().OrderByDescending(a => a.LastActivity);

            // Check available models and validate configuration
            Task.Run(async () => await ValidateModelAvailability());

            var pushClient = PushClient<ScreenWatchUpdateNotification>.Register(
                PushNotificationType.ScreenWatchNotification,
                ScreenWatchUpdateNotificationReceived
            );

            try
            {
                ApiClient.ScreenWatch_Start(agents.First().ClientId, 0);
            }
            catch { }

            while (true)
            {
                Console.WriteLine("Waiting for screenwatch to restart ...");

                var sw = ApiClient.ScreenWatch_Status(agents.First().ClientId);

                if (sw.IsActive != true)
                {
                    Thread.Sleep(1000);
                }
                else
                {
                    break;
                }
            }

            pushClient.Connect();

            Console.WriteLine("Waiting for response; type 'q' and enter to finish");
            Console.WriteLine($"Using OpenWebUI at: {_openWebUIBaseUrl}");
            Console.WriteLine($"Using model: {_modelName}");

            while (Console.ReadLine() != "q") continue;

            pushClient.Disconnect();
        }

        public static int LevenshteinDistance(string s, string t)
        {
            int n = s.Length;
            int m = t.Length;
            int[,] d = new int[n + 1, m + 1];

            if (n == 0) return m;
            if (m == 0) return n;

            for (int i = 0; i <= n; i++)
                d[i, 0] = i;
            for (int j = 0; j <= m; j++)
                d[0, j] = j;

            for (int i = 1; i <= n; i++)
            {
                for (int j = 1; j <= m; j++)
                {
                    int cost = (t[j - 1] == s[i - 1]) ? 0 : 1;
                    d[i, j] = Math.Min(
                        Math.Min(d[i - 1, j] + 1, d[i, j - 1] + 1),
                        d[i - 1, j - 1] + cost);
                }
            }

            return d[n, m];
        }

        private static async Task ProcessTextWithOpenWebUI(string text)
        {
            string endpoint = $"{_openWebUIBaseUrl}/api/chat/completions";

            var requestBody = new
            {
                model = _modelName,
                messages = new[]
                {
                    new { role = "system", content = "The following text was extracted from a screenshot of a user's desktop; please summarise in plain language what the user appears to be doing. Try to keep the summary to 200 words or less." },
                    new { role = "user", content = text }
                },
                max_tokens = 500,
                temperature = 0.7
            };

            string jsonRequestBody = JsonSerializer.Serialize(requestBody);

            var handler = new HttpClientHandler();
            if (_bypassSSL)
            {
                handler.ServerCertificateCustomValidationCallback = (sender, cert, chain, sslPolicyErrors) => true;
            }

            using (HttpClient client = new HttpClient(handler))
            {
                try
                {
                    // Set timeout for the request
                    client.Timeout = TimeSpan.FromMinutes(2);

                    // Add authorization header
                    client.DefaultRequestHeaders.Add("Authorization", $"Bearer {_openWebUIApiKey}");

                    HttpContent content = new StringContent(jsonRequestBody, Encoding.UTF8, "application/json");

                    Console.WriteLine($"[{DateTime.Now}] Sending request to OpenWebUI...");

                    HttpResponseMessage response = await client.PostAsync(endpoint, content);

                    if (!response.IsSuccessStatusCode)
                    {
                        string errorContent = await response.Content.ReadAsStringAsync();
                        Console.WriteLine($"[{DateTime.Now}] ERROR: OpenWebUI API request failed with status {response.StatusCode}");
                        Console.WriteLine($"Error details: {errorContent}");

                        // Handle specific model not found error
                        if (response.StatusCode == System.Net.HttpStatusCode.BadRequest && errorContent.Contains("Model not found"))
                        {
                            Console.WriteLine($"[{DateTime.Now}] Model '{_modelName}' not found. Attempting to refresh available models...");
                            await ValidateModelAvailability();
                        }
                        return;
                    }

                    string responseString = await response.Content.ReadAsStringAsync();

                    using (JsonDocument doc = JsonDocument.Parse(responseString))
                    {
                        JsonElement root = doc.RootElement;

                        // Check if the response contains choices (OpenAI-compatible format)
                        if (root.TryGetProperty("choices", out JsonElement choices) && choices.GetArrayLength() > 0)
                        {
                            JsonElement firstChoice = choices[0];
                            JsonElement message = firstChoice.GetProperty("message");
                            string contentValue = message.GetProperty("content").GetString();

                            Console.WriteLine($"[{DateTime.Now}] ACTIVITY UPDATE (OpenWebUI)\n----\n{contentValue}\n----");
                        }
                        else
                        {
                            Console.WriteLine($"[{DateTime.Now}] ERROR: Unexpected response format from OpenWebUI");
                            Console.WriteLine($"Response: {responseString}");
                        }
                    }
                }
                catch (HttpRequestException ex)
                {
                    Console.WriteLine($"[{DateTime.Now}] ERROR: Network error connecting to OpenWebUI - {ex.Message}");
                    Console.WriteLine("Make sure OpenWebUI is running and accessible at the configured URL.");
                }
                catch (TaskCanceledException ex)
                {
                    Console.WriteLine($"[{DateTime.Now}] ERROR: Request timeout to OpenWebUI - {ex.Message}");
                }
                catch (JsonException ex)
                {
                    Console.WriteLine($"[{DateTime.Now}] ERROR: Failed to parse OpenWebUI response - {ex.Message}");
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"[{DateTime.Now}] ERROR: Unexpected error with OpenWebUI - {ex.Message}");
                }
            }
        }

        /// <summary>
        /// Validates that the configured model is available and suggests alternatives
        /// </summary>
        private static async Task ValidateModelAvailability()
        {
            try
            {
                Console.WriteLine($"[{DateTime.Now}] Checking model availability...");
                var availableModels = await GetAvailableModels();

                if (availableModels.Count == 0)
                {
                    Console.WriteLine($"[{DateTime.Now}] WARNING: Could not retrieve available models from OpenWebUI");
                    return;
                }

                Console.WriteLine($"[{DateTime.Now}] Available models: {string.Join(", ", availableModels)}");

                if (!availableModels.Contains(_modelName))
                {
                    Console.WriteLine($"[{DateTime.Now}] WARNING: Model '{_modelName}' not found!");

                    // Try common model name variations
                    var suggestions = availableModels.Where(m =>
                        m.ToLower().Contains("llama") ||
                        m.ToLower().Contains("dolphin") ||
                        m.ToLower().Contains("deepseek")).ToList();

                    if (suggestions.Any())
                    {
                        var suggested = suggestions.First();
                        Console.WriteLine($"[{DateTime.Now}] Auto-switching to available model: {suggested}");
                        _modelName = suggested;
                    }
                    else if (availableModels.Any())
                    {
                        var fallback = availableModels.First();
                        Console.WriteLine($"[{DateTime.Now}] Auto-switching to first available model: {fallback}");
                        _modelName = fallback;
                    }
                }
                else
                {
                    Console.WriteLine($"[{DateTime.Now}] Model '{_modelName}' is available ✓");
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[{DateTime.Now}] WARNING: Could not validate model availability - {ex.Message}");
            }
        }

        /// <summary>
        /// Gets available models from OpenWebUI instance
        /// </summary>
        private static async Task<List<string>> GetAvailableModels()
        {
            var models = new List<string>();
            string endpoint = $"{_openWebUIBaseUrl}/api/models";

            var handler = new HttpClientHandler();
            if (_bypassSSL)
            {
                handler.ServerCertificateCustomValidationCallback = (sender, cert, chain, sslPolicyErrors) => true;
            }

            using (HttpClient client = new HttpClient(handler))
            {
                try
                {
                    client.DefaultRequestHeaders.Add("Authorization", $"Bearer {_openWebUIApiKey}");

                    HttpResponseMessage response = await client.GetAsync(endpoint);

                    if (response.IsSuccessStatusCode)
                    {
                        string responseString = await response.Content.ReadAsStringAsync();
                        using (JsonDocument doc = JsonDocument.Parse(responseString))
                        {
                            JsonElement root = doc.RootElement;
                            if (root.TryGetProperty("data", out JsonElement data))
                            {
                                foreach (JsonElement model in data.EnumerateArray())
                                {
                                    if (model.TryGetProperty("id", out JsonElement id))
                                    {
                                        models.Add(id.GetString());
                                    }
                                }
                            }
                        }
                    }
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"[{DateTime.Now}] WARNING: Could not retrieve models from OpenWebUI - {ex.Message}");
                }
            }

            return models;
        }

        /// <summary>
        /// Sets the OpenWebUI configuration
        /// </summary>
        public static void ConfigureOpenWebUI(string baseUrl, string apiKey, string model = "llama3.1:latest", bool bypassSSL = false)
        {
            _openWebUIBaseUrl = baseUrl.TrimEnd('/');
            _openWebUIApiKey = apiKey;
            _modelName = model;
            _bypassSSL = bypassSSL;

            Console.WriteLine($"OpenWebUI configured: {_openWebUIBaseUrl} using model {_modelName} (SSL bypass: {_bypassSSL})");
        }

        private static string _lastText = "";
        private static float _differenceThreshold = 0.35f;

        private static void ProcessImage(byte[] image)
        {
            var tempFile = $@"c:\windows\temp\nhsample_{Guid.NewGuid()}.jpg";
            var tesseractPath = @"C:\Program Files\Tesseract-OCR\tesseract.exe";

            if (!File.Exists(tesseractPath))
            {
                Console.WriteLine($"[{DateTime.Now}] WARNING: Tesseract not found at {tesseractPath}");
                return;
            }

            File.WriteAllBytes(tempFile, image);

            var p = Process.Start(new ProcessStartInfo()
            {
                FileName = tesseractPath,
                Arguments = $"{tempFile} - -l eng",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = false
            });

            p.Start();

            if (!p.WaitForExit(10000))
            {
                p.Kill(true);
                p.WaitForExit();
            }

            try
            {
                File.Delete(tempFile);
            }
            catch { }

            if (p.ExitCode == 0)
            {
                var output = p.StandardOutput.ReadToEnd();

                if (output.Length > 0)
                {
                    var distance = (float)LevenshteinDistance(_lastText, output);
                    var maxDistance = (float)Math.Max(_lastText.Length, output.Length);

                    if (distance > (_differenceThreshold * maxDistance))
                    {
                        // Use async method but wait for completion
                        Task.Run(async () => await ProcessTextWithOpenWebUI(output));
                        _lastText = output;
                    }
                    else
                    {
                        Console.WriteLine($"[{DateTime.Now}] NO SIGNIFICANT CHANGE IN ACTIVITY");
                    }
                }
            }
            else
            {
                var errorOutput = p.StandardError.ReadToEnd();
                Console.WriteLine($"[{DateTime.Now}] WARNING: Tesseract failed with exit code {p.ExitCode}: {errorOutput}");
            }
        }

        private static object _imageLock = new object();

        private static void ScreenWatchUpdateNotificationReceived(ScreenWatchUpdateNotification notification)
        {
            Console.WriteLine($"Screenwatch: {notification.ClientId} - {notification.UpdateTime} - {notification.ScreenWatchResponse.Command}");

            if (notification.ScreenWatchResponse.Command == EScreenWatchCommandType.CAPTURE &&
                notification.ScreenWatchResponse.Success)
            {
                var capture = ApiClient.ScreenWatch_LastCapture(notification.ClientId);

                Console.WriteLine($"Image captured {capture.CaptureImage.Length:n0} bytes");

                lock (_imageLock)
                {
                    ProcessImage(capture.CaptureImage);
                }
            }
        }
    }
}