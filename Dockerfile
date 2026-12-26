# One image definition for every app. MODULE selects which one: docker build --build-arg MODULE=auth-service .

FROM eclipse-temurin:21-jdk AS build
WORKDIR /workspace
COPY . .
# Builds every module, so the images share this layer and Maven runs only once.
# Tests are skipped because Testcontainers needs Docker; run ./mvnw clean verify for those.
RUN --mount=type=cache,target=/root/.m2 ./mvnw -B -q -DskipTests package

FROM eclipse-temurin:21-jre-alpine
ARG MODULE
WORKDIR /app
COPY --from=build /workspace/${MODULE}/target/${MODULE}.jar app.jar
RUN adduser -S -H app
USER app
ENTRYPOINT ["java", "-jar", "app.jar"]
