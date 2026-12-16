#include <iostream>
#include <string>
#include <vector>
#include <sstream>
#include <cmath>
#include <algorithm>
#include <unordered_map>
#include <cctype>

// 1. Shannon Entropy: detects random DGA phishing domains (e.g., "kyc-98x7z.xyz")
double calculateEntropy(const std::string& text) {
    if (text.empty()) return 0.0;
    std::unordered_map<char, int> freq;
    for (unsigned char c : text) freq[c]++;

    double entropy = 0.0;
    double len = static_cast<double>(text.length());
    for (const auto& pair : freq) {
        double p = pair.second / len;
        entropy -= p * std::log2(p);
    }
    return entropy;
}

// 2. Levenshtein Edit Distance: catches brand typosquatting (e.g., "paytrn" vs "paytm")
int editDistance(const std::string& s1, const std::string& s2) {
    size_t m = s1.size(), n = s2.size();
    std::vector<std::vector<int>> dp(m + 1, std::vector<int>(n + 1));

    for (size_t i = 0; i <= m; ++i) dp[i][0] = static_cast<int>(i);
    for (size_t j = 0; j <= n; ++j) dp[0][j] = static_cast<int>(j);

    for (size_t i = 1; i <= m; ++i) {
        for (size_t j = 1; j <= n; ++j) {
            int cost = (s1[i - 1] == s2[j - 1]) ? 0 : 1;
            dp[i][j] = std::min({
                dp[i - 1][j] + 1,
                dp[i][j - 1] + 1,
                dp[i - 1][j - 1] + cost
            });
        }
    }
    return dp[m][n];
}

// Strip punctuation from tokens for cleaner brand matching
std::string cleanToken(const std::string& raw) {
    std::string out;
    for (unsigned char c : raw) {
        if (std::isalnum(c)) out += static_cast<char>(std::tolower(c));
    }
    return out;
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        std::cout << "{\"cpp_score\": 0, \"entropy\": 0.0, \"brand\": \"none\", \"flags\": []}\n";
        return 0;
    }

    std::string input = argv[1];
    std::string lowerInput = input;
    std::transform(lowerInput.begin(), lowerInput.end(), lowerInput.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });

    int score = 0;
    double maxUrlEntropy = 0.0;
    std::string matchedBrand = "none";
    std::vector<std::string> flags;

    std::vector<std::string> targetBrands = {
        "sbi", "hdfc", "icici", "axis", "paytm", "phonepe", "gpay", "uidai", "trai", "epfo"
    };

    // Tokenize message by whitespace to inspect URLs and words individually
    std::istringstream iss(lowerInput);
    std::string word;
    while (iss >> word) {
        // Check URL entropy
        if (word.find("http://") != std::string::npos ||
            word.find("https://") != std::string::npos ||
            word.find("www.") != std::string::npos) {
            double ent = calculateEntropy(word);
            if (ent > maxUrlEntropy) maxUrlEntropy = ent;
            if (ent > 4.1) {
                score += 30;
                flags.push_back("High-entropy URL");
            }
        }

        // Check exact or 1-character typosquatting brand impersonation
        std::string token = cleanToken(word);
        if (token.size() >= 3 && matchedBrand == "none") {
            for (const auto& brand : targetBrands) {
                if (token == brand) {
                    matchedBrand = brand;
                    score += 20;
                    flags.push_back("Brand mention: " + brand);
                    break;
                } else if (brand.size() >= 4 && editDistance(token, brand) == 1) {
                    matchedBrand = brand + " (typosquat)";
                    score += 40;
                    flags.push_back("Typosquatting: " + token);
                    break;
                }
            }
        }
    }

    // Check high-risk extensions & shorteners
    std::vector<std::string> riskyPatterns = {
        ".apk", ".xyz", ".top", ".tk", ".click", ".buzz", "bit.ly", "tinyurl.com"
    };
    for (const auto& pat : riskyPatterns) {
        if (lowerInput.find(pat) != std::string::npos) {
            score += 35;
            flags.push_back("Risky link/file: " + pat);
            break;
        }
    }

    if (score > 100) score = 100;

    // Print valid JSON to stdout
    std::cout << "{\"cpp_score\": " << score
              << ", \"entropy\": " << maxUrlEntropy
              << ", \"brand\": \"" << matchedBrand << "\""
              << ", \"flags\": [";
    for (size_t i = 0; i < flags.size(); ++i) {
        std::cout << "\"" << flags[i] << "\"" << (i + 1 < flags.size() ? ", " : "");
    }
    std::cout << "]}\n";

    return 0;
}
