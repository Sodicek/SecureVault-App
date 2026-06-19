using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace SecureVault.Core;

public sealed class PasswordGenerator
{
    private const string Uppercase = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    private const string Lowercase = "abcdefghijkmnopqrstuvwxyz";
    private const string Digits = "23456789";
    private const string Symbols = "!@#$%^&*()-_=+[]{};:,.?";
    private const string Similar = "Il1O0|`'\"";

    // 538 words — 5-word passphrase gives ~45 bits of entropy (vs ~24 bits with the original 28-word list)
    private static readonly string[] Words =
    [
        "able", "acorn", "actor", "agent", "agile", "alarm", "album", "alert", "alien", "alpha", "amber", "angel",
        "ankle", "anvil", "apple", "apron", "arrow", "asset", "atlas", "attic", "audio", "badge", "baker", "banjo",
        "baron", "basic", "beach", "bench", "berry", "bison", "blade", "blast", "blend", "blind", "block", "bloom",
        "board", "bonus", "boost", "bound", "brace", "brain", "brand", "brave", "bread", "break", "breed", "brick",
        "brief", "bring", "brisk", "broad", "brook", "brush", "build", "burst", "camel", "candy", "cargo", "cedar",
        "chain", "chalk", "charm", "chart", "chess", "chest", "chief", "child", "chill", "chord", "civic", "claim",
        "class", "clean", "clear", "clerk", "cliff", "climb", "clock", "cloud", "coach", "coast", "cobra", "comet",
        "comic", "coral", "count", "court", "craft", "crane", "crash", "crawl", "cream", "creek", "crisp", "cross",
        "crowd", "crown", "curve", "cycle", "dairy", "daisy", "dance", "datum", "decoy", "delta", "dense", "depot",
        "depth", "digit", "disco", "dodge", "donor", "draft", "drain", "drama", "drawl", "dream", "dress", "drift",
        "drill", "drink", "drive", "drone", "dusty", "dwarf", "eagle", "earth", "eight", "elect", "elite", "elbow",
        "ember", "empty", "epoch", "equal", "error", "essay", "event", "exact", "exist", "extra", "fable", "facet",
        "faith", "fancy", "feast", "fence", "ferry", "fetch", "fever", "field", "fifth", "fight", "final", "first",
        "fixed", "flare", "flash", "flask", "fleet", "flesh", "float", "flood", "floor", "flora", "flour", "flute",
        "focus", "force", "forge", "forth", "forum", "found", "frame", "frank", "fraud", "fresh", "front", "frost",
        "fruit", "gamma", "ghost", "glade", "glare", "glass", "globe", "gloom", "glory", "gloss", "glove", "grace",
        "grade", "grain", "grand", "grant", "graph", "grasp", "grass", "great", "green", "greet", "grief", "grind",
        "group", "grove", "guide", "guild", "happy", "hardy", "harsh", "haven", "heart", "hedge", "heist", "herbs",
        "heron", "hinge", "holly", "honey", "honor", "horse", "hotel", "hound", "human", "humor", "hurry", "ideal",
        "image", "inbox", "index", "inner", "input", "ivory", "jelly", "jewel", "joker", "jumbo", "knack", "knife",
        "knock", "koala", "label", "lance", "large", "laser", "latch", "laugh", "layer", "learn", "lease", "ledge",
        "legal", "lemon", "level", "light", "limit", "liner", "local", "lodge", "logic", "lotus", "lucid", "lucky",
        "lunar", "lyric", "magic", "major", "maker", "mango", "manor", "maple", "march", "match", "mayor", "mercy",
        "merit", "metal", "micro", "might", "minor", "mixed", "model", "money", "month", "moral", "motor", "mount",
        "mouth", "music", "naive", "nerve", "night", "noble", "north", "notch", "novel", "ocean", "olive", "onset",
        "opera", "orbit", "order", "outer", "oxide", "ozone", "paint", "panda", "panel", "paper", "party", "patch",
        "pause", "peace", "peach", "pearl", "penny", "perch", "phase", "phone", "photo", "piano", "pilot", "pixel",
        "place", "plain", "plane", "plant", "plaza", "point", "polar", "poppy", "power", "press", "price", "pride",
        "prime", "print", "prize", "probe", "proof", "proud", "proxy", "pulse", "punch", "query", "quest", "quick",
        "quiet", "quota", "quote", "radar", "radio", "rally", "ranch", "range", "rapid", "ratio", "reach", "ready",
        "realm", "rebel", "recap", "regal", "relay", "remix", "renew", "reset", "ridge", "right", "river", "robin",
        "robot", "rocky", "roost", "rough", "round", "royal", "ruler", "saint", "sauce", "scale", "scene", "scout",
        "sedan", "sense", "seven", "shade", "shaft", "shake", "shame", "shape", "share", "shark", "sharp", "shelf",
        "shell", "shift", "shine", "shirt", "short", "shout", "sigma", "sight", "since", "sixth", "skate", "skill",
        "slate", "sleek", "slide", "slope", "smart", "smile", "smoke", "snake", "solar", "solid", "sound", "south",
        "space", "spark", "spawn", "speak", "speed", "spell", "spend", "spice", "spike", "spine", "spoke", "spoon",
        "spray", "squad", "stack", "staff", "stage", "stain", "stake", "stand", "start", "state", "steel", "stern",
        "stick", "stock", "stone", "story", "strap", "straw", "steam", "storm", "stump", "style", "sugar", "suite",
        "surge", "swift", "sword", "table", "talon", "tango", "taste", "teach", "theme", "third", "thorn", "three",
        "tiger", "tight", "timer", "toast", "token", "topic", "torch", "total", "touch", "tough", "tower", "track",
        "trade", "trail", "train", "trait", "trial", "trick", "troop", "trust", "truth", "tulip", "tutor", "twist",
        "ultra", "umbra", "under", "union", "unite", "until", "upper", "urban", "usage", "valid", "value", "vapor",
        "vault", "verse", "vigor", "viola", "viral", "vital", "vivid", "vocal", "voter", "watch", "water", "waver",
        "weary", "wedge", "weird", "whale", "wheat", "wheel", "while", "white", "whole", "witch", "witty", "woods",
        "world", "worry", "worth", "xenon", "yacht", "yield", "young", "youth", "zebra", "zesty"
    ];

    public GeneratedPassword Generate(GeneratorOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (options.Length is < 8 or > 128)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "Password length must be between 8 and 128.");
        }

        var requiredSets = BuildRequiredSets(options);
        if (requiredSets.Count == 0)
        {
            throw new InvalidOperationException("Select at least one character type.");
        }

        var alphabet = string.Concat(requiredSets);
        if (options.ExcludeSimilar)
        {
            alphabet = new string(alphabet.Where(c => !Similar.Contains(c)).Distinct().ToArray());
            requiredSets = requiredSets
                .Select(set => new string(set.Where(c => !Similar.Contains(c)).ToArray()))
                .Where(set => set.Length > 0)
                .ToList();
        }

        var chars = new List<char>(options.Length);
        foreach (var set in requiredSets)
        {
            chars.Add(Pick(set));
        }

        while (chars.Count < options.Length)
        {
            chars.Add(Pick(alphabet));
        }

        Shuffle(chars);
        var password = new string(chars.ToArray());
        return new GeneratedPassword(password, EstimateEntropy(password, alphabet.Length), EvaluateStrength(password));
    }

    public GeneratedPassword GeneratePassphrase(int wordCount = 5, string separator = "-", bool includeNumber = true)
    {
        if (wordCount is < 3 or > 12)
        {
            throw new ArgumentOutOfRangeException(nameof(wordCount), "Passphrases must use 3 to 12 words.");
        }

        var selected = Enumerable.Range(0, wordCount).Select(_ => Words[RandomNumberGenerator.GetInt32(Words.Length)]).ToList();
        if (includeNumber)
        {
            selected[^1] += RandomNumberGenerator.GetInt32(10, 100).ToString();
        }

        var phrase = string.Join(separator, selected);
        return new GeneratedPassword(phrase, wordCount * Math.Log2(Words.Length) + (includeNumber ? Math.Log2(90) : 0), EvaluateStrength(phrase));
    }

    public PasswordStrength EvaluateStrength(string password)
    {
        if (string.IsNullOrWhiteSpace(password))
        {
            return PasswordStrength.VeryWeak(["Password is empty."]);
        }

        var warnings = new List<string>();
        var alphabetSize = 0;
        if (password.Any(char.IsUpper)) alphabetSize += 26;
        if (password.Any(char.IsLower)) alphabetSize += 26;
        if (password.Any(char.IsDigit)) alphabetSize += 10;
        if (password.Any(c => !char.IsLetterOrDigit(c))) alphabetSize += 32;

        var entropy = EstimateEntropy(password, Math.Max(alphabetSize, 1));
        if (password.Length < 12) warnings.Add("Use at least 12 characters.");
        if (!password.Any(char.IsUpper) || !password.Any(char.IsLower)) warnings.Add("Mix upper and lower case.");
        if (!password.Any(char.IsDigit)) warnings.Add("Add digits.");
        if (!password.Any(c => !char.IsLetterOrDigit(c))) warnings.Add("Add symbols or use a longer passphrase.");
        if (Regex.IsMatch(password, @"(.)\1{2,}")) warnings.Add("Avoid repeated characters.");
        if (Regex.IsMatch(password.ToLowerInvariant(), @"password|qwerty|admin|welcome|letmein")) warnings.Add("Avoid common words.");

        var score = entropy switch
        {
            < 40 => 1,
            < 60 => 2,
            < 80 => 3,
            < 110 => 4,
            _ => 5
        };

        if (warnings.Count >= 3) score = Math.Max(1, score - 1);
        var label = score switch
        {
            1 => "Weak",
            2 => "Fair",
            3 => "Good",
            4 => "Strong",
            _ => "Excellent"
        };

        return new PasswordStrength(score, label, warnings);
    }

    public static double EstimateEntropy(string password, int alphabetSize)
    {
        if (password.Length == 0 || alphabetSize <= 1) return 0;
        return password.Length * Math.Log2(alphabetSize);
    }

    private static List<string> BuildRequiredSets(GeneratorOptions options)
    {
        var sets = new List<string>();
        if (options.IncludeUppercase) sets.Add(Uppercase);
        if (options.IncludeLowercase) sets.Add(Lowercase);
        if (options.IncludeDigits) sets.Add(Digits);
        if (options.IncludeSymbols) sets.Add(Symbols);
        return sets;
    }

    private static char Pick(string alphabet) => alphabet[RandomNumberGenerator.GetInt32(alphabet.Length)];

    private static void Shuffle(List<char> chars)
    {
        for (var i = chars.Count - 1; i > 0; i--)
        {
            var j = RandomNumberGenerator.GetInt32(i + 1);
            (chars[i], chars[j]) = (chars[j], chars[i]);
        }
    }
}
