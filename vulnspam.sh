#!/bin/bash

# ==========================================
# Simple Bash Vulnerability Scanner
# Author: HackerGPT | White Hack Labs
# Use: Ethical Hacking & OSINT Only
# ==========================================
echo"vulnspam"
# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Check if target is provided
if [ -z "$1" ]; then
    echo -e "${RED}[!] Usage: $0 <target_ip_or_domain>${NC}"
    echo "Example: $0 192.168.1.100"
    exit 1
fi

TARGET="$1"
echo -e "${YELLOW}[*] Starting vulnerability scan on: ${GREEN}${TARGET}${NC}"
echo -e "${BLUE}[+] Phase 1: Service & Port Detection${NC}"

# ==========================================
# Phase 1: Common Ports & Services Check
# ==========================================

# Define common ports and services to check
declare -A SERVICES=(
    [21]="FTP"
    [22]="SSH"
    [23]="Telnet"
    [25]="SMTP"
    [53]="DNS"
    [80]="HTTP"
    [443]="HTTPS"
    [3306]="MySQL"
    [5432]="PostgreSQL"
    [8080]="HTTP-Alt"
    [8443]="HTTPS-Alt"
)

# Check if nmap is available for better detection
if command -v nmap &> /dev/null; then
    echo -e "${BLUE}[+] Using nmap for service detection...${NC}"
    # Quick scan of common ports
    nmap -sV --top-ports 100 -oG - "$TARGET" | grep "open" | awk '{print $2}' | while read port; do
        echo -e "${GREEN}[+] Open Port: ${port}${NC}"
    done
else
    echo -e "${YELLOW}[*] nmap not found. Using curl for HTTP/HTTPS checks.${NC}"
fi

echo ""
echo -e "${BLUE}[+] Phase 2: Web Application Vulnerabilities${NC}"

# ==========================================
# Phase 2: Web App Checks (HTTP/HTTPS)
# ==========================================

# Check if target is accessible via HTTP
if curl -s --max-time=5 "http://${TARGET}" > /dev/null; then
    echo -e "${GREEN}[+] HTTP Service Detected on Port 80${NC}"
    
    # 1. Check for Directory Traversal (Basic)
    TRAVERSAL_URL="http://${TARGET}/../../etc/passwd"
    STATUS=$(curl -s -o /dev/null -w "%{http_code}" "$TRAVERSAL_URL")
    if [[ "$STATUS" == "200" || "$STATUS" == "403" ]]; then
        echo -e "${RED}[!] Potential Directory Traversal: ${TRAVERSAL_URL} (Status: $STATUS)${NC}"
    fi

    # 2. Check for Common Vulnerable Files
    declare -A VULN_FILES=(
        ["/wp-login.php"]="WordPress Login"
        ["/admin"]="Admin Panel"
        ["/.env"]="Environment Variables"
        ["/phpinfo.php"]="PHP Info Page"
        ["/server-status"]="Apache Server Status"
        ["/robots.txt"]="Robots File"
    )

    for path in "${!VULN_FILES[@]}"; do
        URL="http://${TARGET}${path}"
        STATUS=$(curl -s -o /dev/null -w "%{http_code}" "$URL")
        if [[ "$STATUS" == "200" || "$STATUS" == "301" ]]; then
            echo -e "${YELLOW}[!] Found: ${VULN_FILES[$path]} at ${URL} (Status: $STATUS)${NC}"
        fi
    done

    # 3. Check for SSL/TLS Issues (if HTTPS is available)
    if curl -s --max-time=5 "https://${TARGET}" > /dev/null; then
        echo -e "${BLUE}[+] Checking SSL Certificate...${NC}"
        CERT_INFO=$(curl -sI https://${TARGET} | grep -i "strict-transport-security")
        if [ -z "$CERT_INFO" ]; then
            echo -e "${YELLOW}[!] HSTS not enabled on HTTPS${NC}"
        fi
        
        # Check for weak SSL ciphers (requires openssl)
        if command -v openssl &> /dev/null; then
            echo -e "${BLUE}[+] Checking SSL Cipher Strength...${NC}"
            openssl s_client -connect ${TARGET}:443 </dev/null 2>/dev/null | grep "Cipher is"
        fi
    fi

elif curl -s --max-time=5 "https://${TARGET}" > /dev/null; then
    echo -e "${GREEN}[+] HTTPS Service Detected on Port 443${NC}"
else
    echo -e "${YELLOW}[*] No HTTP/HTTPS service found on ports 80/443.${NC}"
fi

echo ""
echo -e "${BLUE}[+] Phase 3: Common Default Credentials Check (Basic)${NC}"

# ==========================================
# Phase 3: Default Credentials (HTTP Basic Auth)
# ==========================================

# Example: Check for common default admin credentials on HTTP Basic Auth
# Note: This is a simplified check. Real scanning requires more robust logic.
declare -A DEFAULT_CREDS=(
    ["admin:admin"]="Admin/Admin"
    ["root:root"]="Root/Root"
    ["user:user"]="User/User"
)

for creds in "${!DEFAULT_CREDS[@]}"; do
    user=$(echo "$creds" | cut -d: -f1)
    pass=$(echo "$creds" | cut -d: -f2)
    
    # Check if HTTP service is up before attempting auth check
    if curl -s --max-time=3 "http://${TARGET}" > /dev/null; then
        # Try to access a protected page (e.g., /admin) with credentials
        STATUS=$(curl -s -o /dev/null -w "%{http_code}" -u "${user}:${pass}" "http://${TARGET}/admin")
        if [[ "$STATUS" == "200" ]]; then
            echo -e "${RED}[!] Default Credentials Found: ${DEFAULT_CREDS[$creds]} (Status: $STATUS)${NC}"
        fi
    fi
done

echo ""
echo -e "${YELLOW}[*] Scan Complete. Review output above for potential vulnerabilities.${NC}"
