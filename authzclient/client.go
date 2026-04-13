package authzclient

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// Client represents an authorization service client
type Client struct {
	baseURL    string
	httpClient *http.Client
}

// Config holds the configuration for the authorization client
type Config struct {
	BaseURL string        // Base URL of the authorization service
	Timeout time.Duration // HTTP request timeout
}

// IsAuthorizedRequest represents the request payload for IsAuthorized API
type IsAuthorizedRequest struct {
	Token     string `json:"token"`
	TokenType string `json:"tokenType"`
}

// IsAuthorizedResponse represents the response from IsAuthorized API
type IsAuthorizedResponse struct {
	Authorized bool              `json:"authorized"`
	Message    string            `json:"message,omitempty"`
	Metadata   map[string]string `json:"metadata,omitempty"`
}

// ErrorResponse represents an error response from the authorization service
type ErrorResponse struct {
	Error   string `json:"error"`
	Message string `json:"message,omitempty"`
	Code    string `json:"code,omitempty"`
}

// NewClient creates a new authorization service client
func NewClient(config Config) *Client {
	if config.Timeout == 0 {
		config.Timeout = 10 * time.Second
	}

	return &Client{
		baseURL: config.BaseURL,
		httpClient: &http.Client{
			Timeout: config.Timeout,
		},
	}
}

// IsAuthorized calls the authorization service to check if a token is authorized
func (c *Client) IsAuthorized(ctx context.Context, req IsAuthorizedRequest) (*IsAuthorizedResponse, error) {
	if req.Token == "" {
		return nil, fmt.Errorf("token is required")
	}

	// Create HTTP request
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	// Set headers
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Authorization", req.Token)
	httpReq.Header.Set("X-Token-Type", req.TokenType)

	// Execute request
	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("failed to execute request: %w", err)
	}
	defer resp.Body.Close()

	// Read response body
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response body: %w", err)
	}

	// Handle non-2xx status codes
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errResp ErrorResponse
		if err := json.Unmarshal(respBody, &errResp); err != nil {
			return nil, fmt.Errorf("authorization failed with status %d: %s", resp.StatusCode, string(respBody))
		}
		return nil, fmt.Errorf("authorization failed: %s (code: %s)", errResp.Message, errResp.Code)
	}

	// Parse successful response
	var authResp IsAuthorizedResponse
	if err := json.Unmarshal(respBody, &authResp); err != nil {
		return nil, fmt.Errorf("failed to unmarshal response: %w", err)
	}

	return &authResp, nil
}
