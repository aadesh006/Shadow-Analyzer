#include "../include/policy_sync.h"
#include "../include/shadow_watch.h"
#include <iostream>
#include <fstream>
#include <sstream>
#include <set>
#include <sys/stat.h>
#include <curl/curl.h>

// Working threat feed URL (Feodo Tracker is stable)
static const char* FEODO_TRACKER_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.txt";

// Curl write callback
static size_t write_callback(void* contents, size_t size, size_t nmemb, void* userp) {
    ((std::string*)userp)->append((char*)contents, size * nmemb);
    return size * nmemb;
}

PolicySync::PolicySync() {
    curl_global_init(CURL_GLOBAL_DEFAULT);
}

PolicySync::~PolicySync() {
    curl_global_cleanup();
}

bool PolicySync::download_url(const std::string& url, std::string& content) {
    CURL* curl = curl_easy_init();
    if (!curl) {
        last_error_ = "Failed to initialize curl";
        return false;
    }

    CURLcode res;
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_callback);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &content);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 30L);
    curl_easy_setopt(curl, CURLOPT_USERAGENT, "Shadow-Analyzer/1.0");

    res = curl_easy_perform(curl);
    
    if (res != CURLE_OK) {
        last_error_ = std::string("Curl error: ") + curl_easy_strerror(res);
        curl_easy_cleanup(curl);
        return false;
    }

    long http_code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
    curl_easy_cleanup(curl);

    if (http_code != 200) {
        last_error_ = "HTTP error: " + std::to_string(http_code);
        return false;
    }

    return true;
}

bool PolicySync::fetch_feodo_tracker(std::vector<std::string>& ips) {
    std::cout << "[Policy] Fetching Feodo Tracker (C2 IPs)..." << std::endl;
    
    std::string content;
    if (!download_url(FEODO_TRACKER_URL, content)) {
        std::cerr << "[Policy] Failed to fetch Feodo Tracker: " << last_error_ << std::endl;
        return false;
    }

    // Parse line by line
    std::istringstream stream(content);
    std::string line;
    int count = 0;

    while (std::getline(stream, line)) {
        // Skip comments and empty lines
        if (line.empty() || line[0] == '#') continue;
        
        // Trim whitespace
        size_t start = line.find_first_not_of(" \t\r\n");
        size_t end = line.find_last_not_of(" \t\r\n");
        if (start == std::string::npos) continue;
        
        std::string ip = line.substr(start, end - start + 1);
        ips.push_back(ip);
        count++;
    }

    std::cout << "[Policy] Fetched " << count << " IPs from Feodo Tracker" << std::endl;
    return true;
}

bool PolicySync::write_ips_file(const std::vector<std::string>& ips) {
    // Create directory if it doesn't exist
    mkdir(THREAT_FEED_DIR, 0755);

    std::ofstream file(IPS_FILE);
    if (!file.is_open()) {
        last_error_ = std::string("Failed to open ") + IPS_FILE;
        return false;
    }

    file << "# Shadow Threat Intelligence - Malicious IPs" << std::endl;
    file << "# Last updated: " << __DATE__ << " " << __TIME__ << std::endl;
    file << "# Sources: Feodo Tracker, built-in" << std::endl;
    file << "#" << std::endl;

    for (const auto& ip : ips) {
        file << ip << std::endl;
    }

    file.close();
    std::cout << "[Policy] Wrote " << ips.size() << " IPs to " << IPS_FILE << std::endl;
    return true;
}

bool PolicySync::write_domains_file(const std::vector<std::string>& domains) {
    // Create directory if it doesn't exist
    mkdir(THREAT_FEED_DIR, 0755);

    std::ofstream file(DOMAINS_FILE);
    if (!file.is_open()) {
        last_error_ = std::string("Failed to open ") + DOMAINS_FILE;
        return false;
    }

    file << "# Shadow Threat Intelligence - Malicious Domains" << std::endl;
    file << "# Last updated: " << __DATE__ << " " << __TIME__ << std::endl;
    file << "# Sources: Built-in (axios, TanStack attacks)" << std::endl;
    file << "#" << std::endl;

    for (const auto& domain : domains) {
        file << domain << std::endl;
    }

    file.close();
    std::cout << "[Policy] Wrote " << domains.size() << " domains to " << DOMAINS_FILE << std::endl;
    return true;
}

bool PolicySync::reload_daemon() {
    std::cout << "[Policy] Triggering daemon reload..." << std::endl;
    
    // Send RELOAD_CONFIG command to daemon via IPC
    std::string response;
    if (!ShadowWatchDaemon::send_ipc_command(IPCCommand::RELOAD_CONFIG, response)) {
        std::cerr << "[Policy] Warning: Failed to reload daemon. Is it running?" << std::endl;
        std::cerr << "[Policy] You may need to restart manually: shadow watch stop && shadow watch start" << std::endl;
        return false;
    }

    std::cout << "[Policy] " << response << std::endl;
    return true;
}

bool PolicySync::sync() {
    std::cout << "=== Shadow Policy Sync ===" << std::endl;
    std::cout << "[Policy] Fetching threat intelligence..." << std::endl;

    std::vector<std::string> all_ips;
    std::vector<std::string> all_domains;

    // Fetch from Feodo Tracker (primary source)
    if (fetch_feodo_tracker(all_ips)) {
        std::cout << "[Policy] ✓ Feodo Tracker fetch successful" << std::endl;
    } else {
        std::cout << "[Policy] ⚠ Feodo Tracker unavailable, using built-in list" << std::endl;
    }

    // Add built-in high-confidence threats from known attacks
    std::cout << "[Policy] Adding built-in threat intelligence..." << std::endl;
    
    // Known C2 IPs from axios/TanStack attacks
    all_ips.push_back("185.220.101.47");  // axios attack
    all_ips.push_back("185.220.101.34");
    all_ips.push_back("185.220.101.35");
    all_ips.push_back("185.220.101.36");
    all_ips.push_back("185.220.101.48");
    all_ips.push_back("45.142.212.100");
    all_ips.push_back("91.92.255.80");
    all_ips.push_back("194.165.16.29");
    
    // Known malicious domains
    all_domains.push_back("sfrclak.com");          // axios attack C2
    all_domains.push_back("git-tanstack.com");     // TanStack attack C2
    all_domains.push_back("ngrok.io");             // Tunnel service (commonly abused)
    all_domains.push_back("ngrok-free.app");
    all_domains.push_back("localtunnel.me");
    all_domains.push_back("serveo.net");
    all_domains.push_back("webhook.site");         // Data exfil
    all_domains.push_back("requestbin.net");
    all_domains.push_back("pipedream.net");
    
    if (all_ips.empty() && all_domains.empty()) {
        std::cerr << "[Policy] Error: No threat data available" << std::endl;
        return false;
    }

    // Write to files
    if (!write_ips_file(all_ips)) {
        std::cerr << "[Policy] Error: " << last_error_ << std::endl;
        return false;
    }

    if (!write_domains_file(all_domains)) {
        std::cerr << "[Policy] Error: " << last_error_ << std::endl;
        return false;
    }

    std::cout << "\n[Policy] ✓ Sync complete!" << std::endl;
    std::cout << "[Policy] Total: " << all_ips.size() << " IPs, " 
              << all_domains.size() << " domains" << std::endl;

    // Auto-reload daemon
    reload_daemon();

    return true;
}

// Stub implementations for deprecated feeds
bool PolicySync::fetch_urlhaus(std::vector<std::string>& domains) {
    // URLhaus bulk downloads deprecated by abuse.ch
    return false;
}

bool PolicySync::fetch_threatfox(std::vector<std::string>& ips, std::vector<std::string>& domains) {
    // ThreatFox bulk downloads deprecated by abuse.ch
    return false;
}
