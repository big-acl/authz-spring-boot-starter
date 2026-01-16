FROM eclipse-temurin:17-jdk-alpine as build

WORKDIR /app
COPY . .

RUN ./mvnw -f ../pom.xml clean package -pl authz-sample-app -am -DskipTests

FROM eclipse-temurin:17-jre-alpine

WORKDIR /app
COPY --from=build /app/target/*.jar app.jar

EXPOSE 8080

ENTRYPOINT ["java", "-jar", "app.jar"]
