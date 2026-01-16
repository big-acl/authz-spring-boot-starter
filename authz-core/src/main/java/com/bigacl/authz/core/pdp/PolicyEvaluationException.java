package com.bigacl.authz.core.pdp;

/**
 * Exception thrown when policy evaluation fails.
 */
public class PolicyEvaluationException extends RuntimeException {

    private final String pdpType;
    private final ErrorCode errorCode;

    public PolicyEvaluationException(String message) {
        super(message);
        this.pdpType = null;
        this.errorCode = ErrorCode.UNKNOWN;
    }

    public PolicyEvaluationException(String message, Throwable cause) {
        super(message, cause);
        this.pdpType = null;
        this.errorCode = ErrorCode.UNKNOWN;
    }

    public PolicyEvaluationException(String pdpType, String message) {
        super(message);
        this.pdpType = pdpType;
        this.errorCode = ErrorCode.UNKNOWN;
    }

    public PolicyEvaluationException(String pdpType, String message, Throwable cause) {
        super(message, cause);
        this.pdpType = pdpType;
        this.errorCode = ErrorCode.UNKNOWN;
    }

    public PolicyEvaluationException(String pdpType, ErrorCode errorCode, String message) {
        super(message);
        this.pdpType = pdpType;
        this.errorCode = errorCode;
    }

    public PolicyEvaluationException(String pdpType, ErrorCode errorCode, String message, Throwable cause) {
        super(message, cause);
        this.pdpType = pdpType;
        this.errorCode = errorCode;
    }

    public String getPdpType() {
        return pdpType;
    }

    public ErrorCode getErrorCode() {
        return errorCode;
    }

    /**
     * Error codes for policy evaluation failures.
     */
    public enum ErrorCode {
        /** Unknown or unspecified error */
        UNKNOWN,
        /** PDP is not reachable */
        CONNECTION_ERROR,
        /** Request timed out */
        TIMEOUT,
        /** Authentication to PDP failed */
        AUTHENTICATION_ERROR,
        /** Invalid request format */
        INVALID_REQUEST,
        /** Policy not found */
        POLICY_NOT_FOUND,
        /** Internal PDP error */
        PDP_ERROR
    }
}
