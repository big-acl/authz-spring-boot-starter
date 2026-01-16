package com.bigacl.authz.sample.model;

import java.time.Instant;

/**
 * Sample domain model representing a document.
 */
public class Document {

    private String id;
    private String title;
    private String content;
    private String ownerId;
    private String department;
    private boolean confidential;
    private Instant createdAt;
    private Instant updatedAt;

    public Document() {
    }

    public Document(String id, String title, String content, String ownerId) {
        this.id = id;
        this.title = title;
        this.content = content;
        this.ownerId = ownerId;
        this.confidential = false;
        this.createdAt = Instant.now();
        this.updatedAt = Instant.now();
    }

    // Getters and setters

    public String getId() {
        return id;
    }

    public void setId(String id) {
        this.id = id;
    }

    public String getTitle() {
        return title;
    }

    public void setTitle(String title) {
        this.title = title;
    }

    public String getContent() {
        return content;
    }

    public void setContent(String content) {
        this.content = content;
    }

    public String getOwnerId() {
        return ownerId;
    }

    public void setOwnerId(String ownerId) {
        this.ownerId = ownerId;
    }

    public String getDepartment() {
        return department;
    }

    public void setDepartment(String department) {
        this.department = department;
    }

    public boolean isConfidential() {
        return confidential;
    }

    public void setConfidential(boolean confidential) {
        this.confidential = confidential;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(Instant createdAt) {
        this.createdAt = createdAt;
    }

    public Instant getUpdatedAt() {
        return updatedAt;
    }

    public void setUpdatedAt(Instant updatedAt) {
        this.updatedAt = updatedAt;
    }
}
