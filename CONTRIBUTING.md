# Contributing to AuthZ Spring Boot Starter

Thank you for your interest in contributing to AuthZ Spring Boot Starter! This document provides guidelines and information for contributors.

## Code of Conduct

By participating in this project, you agree to abide by our code of conduct:

- Be respectful and inclusive
- Be patient and welcoming
- Be thoughtful
- Be professional
- Focus on what is best for the community

## How to Contribute

### Reporting Bugs

Before creating a bug report, please check if the issue has already been reported. If not, create an issue with:

1. A clear, descriptive title
2. Steps to reproduce the issue
3. Expected behavior
4. Actual behavior
5. Your environment (Java version, Spring Boot version, PDP type, etc.)
6. Relevant logs or error messages

### Suggesting Enhancements

Enhancement suggestions are welcome! Please create an issue with:

1. A clear, descriptive title
2. A detailed description of the proposed enhancement
3. Why this enhancement would be useful
4. Any examples or mock-ups if applicable

### Pull Requests

1. Fork the repository
2. Create a feature branch from `main`:
   ```bash
   git checkout -b feature/amazing-feature
   ```
3. Make your changes
4. Write or update tests as needed
5. Ensure all tests pass:
   ```bash
   mvn clean verify
   ```
6. Commit your changes:
   ```bash
   git commit -m 'Add amazing feature'
   ```
7. Push to your fork:
   ```bash
   git push origin feature/amazing-feature
   ```
8. Open a Pull Request

## Development Setup

### Prerequisites

- JDK 17 or higher
- Maven 3.8+
- Docker (for integration tests)

### Building

```bash
# Clone your fork
git clone https://github.com/YOUR_USERNAME/authz-spring-boot-starter.git
cd authz-spring-boot-starter

# Build
mvn clean install

# Run tests
mvn test

# Run with integration tests (requires Docker)
docker run -d -p 8181:8181 openpolicyagent/opa:latest run --server
mvn verify -Pintegration-tests
```

### Code Style

- Follow the existing code style
- Use meaningful variable and method names
- Add Javadoc for public APIs
- Keep methods focused and small
- Write unit tests for new functionality

### Commit Messages

- Use the present tense ("Add feature" not "Added feature")
- Use the imperative mood ("Move cursor to..." not "Moves cursor to...")
- Limit the first line to 72 characters
- Reference issues and pull requests when relevant

Good examples:
- `Add support for custom timeout configuration`
- `Fix cache invalidation for batch requests`
- `Update documentation for AVP connector`

## Project Structure

```
authz-spring-boot-starter/
├── authz-core/                     # Core models and interfaces
├── authz-spring-boot-autoconfigure/ # Auto-configuration
├── authz-spring-boot-starter/      # Starter module
├── authz-pdp-opa/                  # OPA connector
├── authz-pdp-avp/                  # AVP connector
├── authz-pdp-authzen/              # AuthZEN connector
├── authz-test/                     # Testing support (simulated PDP)
└── authz-sample-app/               # Sample application
```

## Testing

### Unit Tests

Each module should have comprehensive unit tests. Use:

- JUnit Jupiter for test framework (JUnit 6, version managed by the Spring Boot BOM)
- Mockito for mocking
- AssertJ for assertions

### Integration Tests

Integration tests should be placed in `src/test/java` with the suffix `IT.java`.

## Documentation

- Update the README if you change user-facing functionality
- Add Javadoc for all public APIs
- Include code examples where helpful

## Review Process

1. All PRs require at least one review
2. CI must pass before merging
3. Keep PRs focused and reasonably sized
4. Respond to review comments promptly

## Questions?

Feel free to open an issue for any questions about contributing.

Thank you for contributing!
