# Build context: the repository root (see docker-compose.yml), because the sample
# application depends on the other modules of the reactor.
FROM eclipse-temurin:17-jdk-alpine AS build

WORKDIR /workspace
COPY . .

RUN ./mvnw -B clean package -pl authz-sample-app -am -DskipTests

FROM eclipse-temurin:17-jre-alpine

WORKDIR /app
COPY --from=build /workspace/authz-sample-app/target/*.jar app.jar

EXPOSE 8080

ENTRYPOINT ["java", "-jar", "app.jar"]
