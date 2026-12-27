FROM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /build
COPY pom.xml .
RUN mvn -B -q dependency:go-offline
COPY src/main src/main
RUN mvn -B -q package

FROM eclipse-temurin:21-jre
COPY --from=build /build/target/filter.jar /filter.jar
USER 1000
ENTRYPOINT ["java", "-jar", "/filter.jar"]
CMD ["/config/filter.yaml"]
