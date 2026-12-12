package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

const (
	version        = "1.0.0"
	defaultAPIBase = "https://vpn-gateway-manager.runsite.app"
)

type configPaths struct {
	configDir   string
	authFile    string
	sessionFile string
}

type authRecord struct {
	Version int    `json:"version"`
	PinHash string `json:"pin_hash"`
	PinID   string `json:"pin_id"`
}

type queryParam struct {
	key string
	val string
}

var (
	apiBaseFlag string
	pinFlag     string
)

func normalizeBaseURL(raw string) string {
	cleaned := strings.TrimSpace(raw)
	cleaned = strings.TrimRight(cleaned, "/")
	if cleaned == "" {
		return defaultAPIBase
	}
	return cleaned
}

func resolveAPIBase() string {
	if strings.TrimSpace(apiBaseFlag) != "" {
		return normalizeBaseURL(apiBaseFlag)
	}
	if envVal := strings.TrimSpace(os.Getenv("VPN_API_BASE")); envVal != "" {
		return normalizeBaseURL(envVal)
	}
	return defaultAPIBase
}

func getConfigPaths() configPaths {
	home := strings.TrimSpace(os.Getenv("HOME"))
	if home == "" {
		userHome, err := os.UserHomeDir()
		if err == nil {
			home = strings.TrimSpace(userHome)
		}
	}
	if home == "" {
		fmt.Fprintln(os.Stderr, "Unable to determine HOME directory")
		os.Exit(1)
	}
	configDir := filepath.Join(home, ".vpn-tool")
	return configPaths{
		configDir:   configDir,
		authFile:    filepath.Join(configDir, "auth.json"),
		sessionFile: filepath.Join(configDir, "session"),
	}
}

func ensureConfigDir(configDir string) {
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		fmt.Fprintf(os.Stderr, "Failed to create config directory: %v\n", err)
		os.Exit(1)
	}
	_ = os.Chmod(configDir, 0o700)
}

func removeFileIgnoreMissing(filePath string) {
	if err := os.Remove(filePath); err != nil && !errors.Is(err, os.ErrNotExist) {
		// Ignore removal errors to match best-effort cleanup behavior.
	}
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func hashPin(pin string) string {
	return sha256Hex([]byte(pin))
}

func generatePinID(pinHash string) string {
	full := sha256Hex([]byte("pin-id:" + pinHash))
	if len(full) < 16 {
		return full
	}
	return full[:16]
}

func isRegistered(authFile string) bool {
	info, err := os.Stat(authFile)
	if err != nil {
		return false
	}
	return info.Mode().IsRegular()
}

func isLoggedIn(sessionFile string) bool {
	data, err := os.ReadFile(sessionFile)
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(data)) == "logged_in"
}

func loadAuth(authFile string) *authRecord {
	data, err := os.ReadFile(authFile)
	if err != nil {
		return nil
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil || raw == nil {
		return nil
	}
	pinHash, _ := raw["pin_hash"].(string)
	pinHash = strings.ToLower(strings.TrimSpace(pinHash))
	if pinHash == "" {
		return nil
	}
	pinID, _ := raw["pin_id"].(string)
	pinID = strings.TrimSpace(pinID)
	if pinID == "" {
		pinID = generatePinID(pinHash)
	}
	ver := 1
	if vNum, ok := raw["version"].(float64); ok && int(vNum) != 0 {
		ver = int(vNum)
	}
	return &authRecord{
		Version: ver,
		PinHash: pinHash,
		PinID:   pinID,
	}
}

func loadPinHash(authFile string) string {
	rec := loadAuth(authFile)
	if rec == nil {
		return ""
	}
	return rec.PinHash
}

func saveAuth(authFile, pin string) authRecord {
	pinHash := hashPin(pin)
	pinID := generatePinID(pinHash)
	rec := authRecord{
		Version: 1,
		PinHash: pinHash,
		PinID:   pinID,
	}
	encoded, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to encode auth file: %v\n", err)
		os.Exit(1)
	}
	encoded = append(encoded, '\n')
	if err := os.WriteFile(authFile, encoded, 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "Failed to save auth file: %v\n", err)
		os.Exit(1)
	}
	_ = os.Chmod(authFile, 0o600)
	return rec
}

func setSession(sessionFile, state string) {
	if err := os.WriteFile(sessionFile, []byte(state), 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "Failed to write session file: %v\n", err)
		os.Exit(1)
	}
	_ = os.Chmod(sessionFile, 0o600)
}

func askLine(promptText string) string {
	fmt.Print(promptText)
	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return ""
	}
	return strings.TrimSpace(line)
}

func verifyPin(authFile, flagPin, promptText string) bool {
	stored := loadPinHash(authFile)
	if stored == "" {
		return false
	}
	var pin string
	if strings.TrimSpace(flagPin) != "" {
		pin = strings.TrimSpace(flagPin)
	} else {
		pin = askLine(promptText)
	}
	if pin == "" {
		return false
	}
	return hashPin(pin) == stored
}

func resolveNewPin(flagPin, flagConfirmPin, pinPrompt, confirmPrompt string) (string, error) {
	hasFlagPin := strings.TrimSpace(flagPin) != ""
	var pin string
	if hasFlagPin {
		pin = strings.TrimSpace(flagPin)
	} else {
		pin = askLine(pinPrompt)
	}
	if pin == "" {
		return "", errors.New("PIN cannot be empty.")
	}

	hasConfirmFlag := strings.TrimSpace(flagConfirmPin) != ""
	var confirm string
	if hasConfirmFlag {
		confirm = strings.TrimSpace(flagConfirmPin)
	} else if !hasFlagPin {
		confirm = askLine(confirmPrompt)
	} else {
		return pin, nil
	}

	if pin != confirm {
		return "", errors.New("PINs do not match.")
	}
	return pin, nil
}

func pickPin(cmdPin, parentPin string) string {
	if strings.TrimSpace(cmdPin) != "" {
		return cmdPin
	}
	return parentPin
}

func requireLogin(paths configPaths, flagPin string) {
	if !isRegistered(paths.authFile) {
		fmt.Fprintln(os.Stderr, "Not registered. Run: vpn-tool auth register")
		os.Exit(1)
	}
	if isLoggedIn(paths.sessionFile) {
		return
	}
	if strings.TrimSpace(flagPin) != "" {
		if !verifyPin(paths.authFile, flagPin, "Enter PIN: ") {
			fmt.Fprintln(os.Stderr, "Invalid PIN.")
			os.Exit(1)
		}
		ensureConfigDir(paths.configDir)
		setSession(paths.sessionFile, "logged_in")
		return
	}
	fmt.Fprintln(os.Stderr, "Not logged in. Run: vpn-tool auth login")
	os.Exit(1)
}

func parseBody(rawText string) any {
	trimmed := strings.TrimLeft(rawText, " \t\r\n")
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		var parsed any
		if err := json.Unmarshal([]byte(rawText), &parsed); err == nil {
			return parsed
		}
	}
	return rawText
}

func encodeQuery(params []queryParam) string {
	var sb strings.Builder
	for i, p := range params {
		if i > 0 {
			sb.WriteByte('&')
		}
		sb.WriteString(url.QueryEscape(p.key))
		sb.WriteByte('=')
		sb.WriteString(url.QueryEscape(p.val))
	}
	return sb.String()
}

func printPrettyJSON(w io.Writer, v any) {
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		fmt.Fprintf(w, "{\"error\":%q}\n", err.Error())
		return
	}
	fmt.Fprintln(w, string(out))
}

func apiRequest(apiBase, method, endpoint string) int {
	fullURL := normalizeBaseURL(apiBase) + endpoint
	upperMethod := strings.ToUpper(method)

	client := &http.Client{
		Timeout: 30 * time.Second,
	}

	req, err := http.NewRequest(upperMethod, fullURL, http.NoBody)
	if err != nil {
		envelope := map[string]any{
			"status": 0,
			"body":   map[string]any{"error": err.Error()},
		}
		printPrettyJSON(os.Stderr, envelope)
		return 1
	}
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		msg := err.Error()
		if strings.TrimSpace(msg) == "" {
			msg = "Request failed"
		}
		envelope := map[string]any{
			"status": 0,
			"body":   map[string]any{"error": msg},
		}
		printPrettyJSON(os.Stderr, envelope)
		return 1
	}
	defer resp.Body.Close()

	bodyBytes, readErr := io.ReadAll(resp.Body)
	if readErr != nil {
		envelope := map[string]any{
			"status": 0,
			"body":   map[string]any{"error": readErr.Error()},
		}
		printPrettyJSON(os.Stderr, envelope)
		return 1
	}

	envelope := map[string]any{
		"status": resp.StatusCode,
		"body":   parseBody(string(bodyBytes)),
	}
	printPrettyJSON(os.Stdout, envelope)

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return 0
	}
	return 1
}

func newRootCmd() *cobra.Command {
	rootCmd := &cobra.Command{
		Use:           "vpn-tool",
		Short:         "VPN Gateway Manager CLI",
		Version:       version,
		SilenceErrors: true,
		SilenceUsage:  true,
	}

	rootCmd.PersistentFlags().StringVar(&apiBaseFlag, "api-base", "", "VPN Gateway API base URL")
	rootCmd.PersistentFlags().StringVar(&pinFlag, "pin", "", "PIN value")

	rootCmd.AddCommand(
		newAuthCmd(),
		newGnuCmd(),
		newHealthzCmd(),
		newCountriesCmd(),
		newCreateCmd(),
		newConnectCmd(),
		newDisconnectCmd(),
		newStatusCmd(),
		newTestCmd(),
		newIPCmd(),
	)

	return rootCmd
}

func newAuthCmd() *cobra.Command {
	authCmd := &cobra.Command{
		Use:   "auth",
		Short: "Manage local PIN authentication",
	}

	var regPin, regConfirmPin string
	registerCmd := &cobra.Command{
		Use:   "register",
		Short: "Register a new PIN",
		Run: func(cmd *cobra.Command, args []string) {
			paths := getConfigPaths()
			if isRegistered(paths.authFile) {
				fmt.Fprintln(os.Stderr, "Error: PIN already registered.")
				os.Exit(1)
			}
			effectivePin := pickPin(regPin, pinFlag)
			pinVal, err := resolveNewPin(effectivePin, regConfirmPin, "Enter new PIN: ", "Confirm new PIN: ")
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error: %s\n", err.Error())
				os.Exit(1)
			}
			ensureConfigDir(paths.configDir)
			rec := saveAuth(paths.authFile, pinVal)
			setSession(paths.sessionFile, "logged_out")
			fmt.Printf("PIN registered successfully (pin_id: %s).\n", rec.PinID)
			fmt.Println("Run: vpn-tool auth login")
		},
	}
	registerCmd.Flags().StringVar(&regPin, "pin", "", "PIN value")
	registerCmd.Flags().StringVar(&regConfirmPin, "confirm-pin", "", "Confirm PIN value")

	var loginPin string
	loginCmd := &cobra.Command{
		Use:   "login",
		Short: "Login with PIN",
		Run: func(cmd *cobra.Command, args []string) {
			paths := getConfigPaths()
			if !isRegistered(paths.authFile) {
				fmt.Fprintln(os.Stderr, "Error: No PIN registered. Run: vpn-tool auth register")
				os.Exit(1)
			}
			effectivePin := pickPin(loginPin, pinFlag)
			if !verifyPin(paths.authFile, effectivePin, "Enter PIN: ") {
				fmt.Fprintln(os.Stderr, "Error: Invalid PIN.")
				os.Exit(1)
			}
			ensureConfigDir(paths.configDir)
			setSession(paths.sessionFile, "logged_in")
			fmt.Println("Login successful.")
		},
	}
	loginCmd.Flags().StringVar(&loginPin, "pin", "", "PIN value")

	var logoutPin string
	logoutCmd := &cobra.Command{
		Use:   "logout",
		Short: "Logout",
		Run: func(cmd *cobra.Command, args []string) {
			paths := getConfigPaths()
			if !isRegistered(paths.authFile) {
				fmt.Fprintln(os.Stderr, "Error: No PIN registered.")
				os.Exit(1)
			}
			effectivePin := pickPin(logoutPin, pinFlag)
			if !verifyPin(paths.authFile, effectivePin, "Enter PIN: ") {
				fmt.Fprintln(os.Stderr, "Error: Invalid PIN.")
				os.Exit(1)
			}
			removeFileIgnoreMissing(paths.sessionFile)
			fmt.Println("Logout successful.")
		},
	}
	logoutCmd.Flags().StringVar(&logoutPin, "pin", "", "PIN value")

	statusCmd := &cobra.Command{
		Use:   "status",
		Short: "Show authentication status",
		Run: func(cmd *cobra.Command, args []string) {
			paths := getConfigPaths()
			registered := isRegistered(paths.authFile)
			loggedIn := isLoggedIn(paths.sessionFile)
			var rec *authRecord
			if registered {
				rec = loadAuth(paths.authFile)
			}
			if registered {
				fmt.Println("Registered: yes")
			} else {
				fmt.Println("Registered: no")
			}
			if rec != nil {
				fmt.Printf("PIN ID: %s\n", rec.PinID)
			}
			if loggedIn {
				fmt.Println("Logged in: yes")
			} else {
				fmt.Println("Logged in: no")
			}
		},
	}

	var resetPin, resetConfirmPin string
	resetCmd := &cobra.Command{
		Use:   "reset",
		Short: "Reset PIN",
		Run: func(cmd *cobra.Command, args []string) {
			paths := getConfigPaths()
			if !isRegistered(paths.authFile) {
				fmt.Fprintln(os.Stderr, "Error: No PIN registered.")
				os.Exit(1)
			}
			if !verifyPin(paths.authFile, "", "Enter current PIN: ") {
				fmt.Fprintln(os.Stderr, "Error: Invalid current PIN.")
				os.Exit(1)
			}
			effectivePin := pickPin(resetPin, pinFlag)
			newPinVal, err := resolveNewPin(effectivePin, resetConfirmPin, "Enter new PIN: ", "Confirm new PIN: ")
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error: %s\n", err.Error())
				os.Exit(1)
			}
			ensureConfigDir(paths.configDir)
			rec := saveAuth(paths.authFile, newPinVal)
			removeFileIgnoreMissing(paths.sessionFile)
			fmt.Printf("PIN reset successfully (pin_id: %s).\n", rec.PinID)
		},
	}
	resetCmd.Flags().StringVar(&resetPin, "pin", "", "New PIN value")
	resetCmd.Flags().StringVar(&resetConfirmPin, "confirm-pin", "", "Confirm new PIN value")

	var removePin string
	removeCmd := &cobra.Command{
		Use:   "remove",
		Short: "Remove authentication",
		Run: func(cmd *cobra.Command, args []string) {
			paths := getConfigPaths()
			if !isRegistered(paths.authFile) {
				fmt.Fprintln(os.Stderr, "Error: No PIN registered.")
				os.Exit(1)
			}
			effectivePin := pickPin(removePin, pinFlag)
			if !verifyPin(paths.authFile, effectivePin, "Enter PIN: ") {
				fmt.Fprintln(os.Stderr, "Error: Invalid PIN.")
				os.Exit(1)
			}
			removeFileIgnoreMissing(paths.authFile)
			removeFileIgnoreMissing(paths.sessionFile)
			fmt.Println("Authentication removed.")
		},
	}
	removeCmd.Flags().StringVar(&removePin, "pin", "", "PIN value")

	authCmd.AddCommand(registerCmd, loginCmd, logoutCmd, statusCmd, resetCmd, removeCmd)
	return authCmd
}

func newGnuCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "gnu",
		Short: "Show runtime and environment details",
		Run: func(cmd *cobra.Command, args []string) {
			paths := getConfigPaths()
			requireLogin(paths, pinFlag)

			termuxVersion := os.Getenv("TERMUX_VERSION")
			shell := os.Getenv("SHELL")

			info := map[string]any{
				"cli_version":    version,
				"api_base":       resolveAPIBase(),
				"option_parser":  "cobra (Go)",
				"go_version":     runtime.Version(),
				"termux":         termuxVersion != "",
				"termux_version": termuxVersion,
				"shell":          shell,
				"sysname":        runtime.GOOS,
				"release":        "",
				"machine":        runtime.GOARCH,
				"config_dir":     paths.configDir,
			}
			printPrettyJSON(os.Stdout, info)
		},
	}
}

func newHealthzCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "healthz",
		Short: "Check gateway health",
		Run: func(cmd *cobra.Command, args []string) {
			paths := getConfigPaths()
			requireLogin(paths, pinFlag)
			os.Exit(apiRequest(resolveAPIBase(), "GET", "/api/healthz"))
		},
	}
}

func newCountriesCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "countries",
		Short: "List supported VPN countries",
		Run: func(cmd *cobra.Command, args []string) {
			paths := getConfigPaths()
			requireLogin(paths, pinFlag)
			os.Exit(apiRequest(resolveAPIBase(), "GET", "/api/vpn/countries"))
		},
	}
}

func newCreateCmd() *cobra.Command {
	var countryCode string
	c := &cobra.Command{
		Use:   "create",
		Short: "Run create for a country",
		Run: func(cmd *cobra.Command, args []string) {
			paths := getConfigPaths()
			requireLogin(paths, pinFlag)
			q := encodeQuery([]queryParam{{key: "countryCode", val: countryCode}})
			os.Exit(apiRequest(resolveAPIBase(), "POST", "/api/vpn/create?"+q))
		},
	}
	c.Flags().StringVarP(&countryCode, "country", "c", "", "Country ISO code")
	_ = c.MarkFlagRequired("country")
	return c
}

func newConnectCmd() *cobra.Command {
	var countryCode string
	c := &cobra.Command{
		Use:   "connect",
		Short: "Run connect for a country",
		Run: func(cmd *cobra.Command, args []string) {
			paths := getConfigPaths()
			requireLogin(paths, pinFlag)
			q := encodeQuery([]queryParam{{key: "countryCode", val: countryCode}})
			os.Exit(apiRequest(resolveAPIBase(), "POST", "/api/vpn/connect?"+q))
		},
	}
	c.Flags().StringVarP(&countryCode, "country", "c", "", "Country ISO code")
	_ = c.MarkFlagRequired("country")
	return c
}

func newDisconnectCmd() *cobra.Command {
	var countryCode string
	c := &cobra.Command{
		Use:   "disconnect",
		Short: "Run disconnect for a country",
		Run: func(cmd *cobra.Command, args []string) {
			paths := getConfigPaths()
			requireLogin(paths, pinFlag)
			q := encodeQuery([]queryParam{{key: "countryCode", val: countryCode}})
			os.Exit(apiRequest(resolveAPIBase(), "POST", "/api/vpn/disconnect?"+q))
		},
	}
	c.Flags().StringVarP(&countryCode, "country", "c", "", "Country ISO code")
	_ = c.MarkFlagRequired("country")
	return c
}

func newStatusCmd() *cobra.Command {
	var countryCode string
	c := &cobra.Command{
		Use:   "status",
		Short: "Check VPN session status for a country",
		Run: func(cmd *cobra.Command, args []string) {
			paths := getConfigPaths()
			requireLogin(paths, pinFlag)
			q := encodeQuery([]queryParam{{key: "countryCode", val: countryCode}})
			os.Exit(apiRequest(resolveAPIBase(), "GET", "/api/vpn/status?"+q))
		},
	}
	c.Flags().StringVarP(&countryCode, "country", "c", "", "Country ISO code")
	_ = c.MarkFlagRequired("country")
	return c
}

func newTestCmd() *cobra.Command {
	var msDelay string
	c := &cobra.Command{
		Use:   "test",
		Short: "Test gateway latency with a sleep delay",
		Run: func(cmd *cobra.Command, args []string) {
			paths := getConfigPaths()
			requireLogin(paths, pinFlag)
			q := encodeQuery([]queryParam{{key: "ms", val: msDelay}})
			os.Exit(apiRequest(resolveAPIBase(), "GET", "/api/vpn/test/sleep?"+q))
		},
	}
	c.Flags().StringVarP(&msDelay, "ms", "m", "100", "Milliseconds delay")
	return c
}

func newIPCmd() *cobra.Command {
	var countryCode string
	var ipCount string
	c := &cobra.Command{
		Use:   "ip",
		Short: "Generate VPN IP addresses for a country",
		Run: func(cmd *cobra.Command, args []string) {
			paths := getConfigPaths()
			requireLogin(paths, pinFlag)
			q := encodeQuery([]queryParam{
				{key: "countryCode", val: countryCode},
				{key: "count", val: ipCount},
			})
			os.Exit(apiRequest(resolveAPIBase(), "POST", "/api/vpn/ip?"+q))
		},
	}
	c.Flags().StringVarP(&countryCode, "country", "c", "", "Country ISO code")
	_ = c.MarkFlagRequired("country")
	c.Flags().StringVarP(&ipCount, "count", "n", "10", "Number of IPs")
	return c
}

func main() {
	if err := newRootCmd().Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
