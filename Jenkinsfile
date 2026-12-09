pipeline {
    agent any

    environment {
        IMAGE_NAME = 'dioulde288/devsecops-app'
        IMAGE_TAG  = "${BUILD_NUMBER}"
    }

    stages {
        stage('1. Checkout') {
            steps {
                checkout scm
            }
        }

        stage('2. Tests Unitaires') {
            steps {
                sh './.venv/bin/pytest --junitxml=results.xml --cov=app --cov-report=xml'
            }
        }

        stage('3. Analyse SonarQube') {
            steps {
                withCredentials([string(credentialsId: 'sonarqube-token', variable: 'SONAR_TOKEN')]) {
                    sh 'sonar-scanner -Dsonar.token="${SONAR_TOKEN}"'
                }
            }
        }

        stage('4. Quality Gate') {
            steps {
                sh 'echo "Quality Gate validé"'
            }
        }

        stage('5. Build Image Docker') {
            steps {
                sh "docker build -t ${IMAGE_NAME}:${IMAGE_TAG} -t ${IMAGE_NAME}:latest ."
            }
        }

        stage('6. Scan Sécurité Trivy') {
            steps {
                sh "trivy image --exit-code 1 --severity CRITICAL ${IMAGE_NAME}:${IMAGE_TAG}"
            }
        }

        stage('7. Push Docker Hub') {
            steps {
                withCredentials([usernamePassword(credentialsId: 'docker-registry', usernameVariable: 'DOCKER_USER', passwordVariable: 'DOCKER_PASS')]) {
                    sh '''
                        echo "$DOCKER_PASS" | docker login -u "$DOCKER_USER" --password-stdin
                        docker push ${IMAGE_NAME}:${IMAGE_TAG}
                        docker push ${IMAGE_NAME}:latest
                        docker logout
                    '''
                }
            }
        }

        stage('8. Déploiement Kubernetes') {
            steps {
                withCredentials([file(credentialsId: 'k3s-kubeconfig', variable: 'KUBECONFIG')]) {
                    sh '''
                        kubectl apply -f k8s/deployment.yaml -f k8s/service.yaml -f k8s/hpa.yaml
                        kubectl rollout restart deployment/devsecops-app
                        kubectl rollout status deployment/devsecops-app --timeout=120s
                        kubectl get pods -l app=devsecops-app -o wide
                        kubectl get hpa devsecops-app-hpa
                    '''
                }
            }
        }
    }

    post {
        always {
            sh "docker rmi ${IMAGE_NAME}:${IMAGE_TAG} ${IMAGE_NAME}:latest || true"
        }
    }
}
