pipeline {
    agent any
    environment {
        APP_PORT = '80'
    }
    stages {
        stage('Show commit') {
            steps {
                sh 'git log -1 --oneline'
                sh 'ls'
            }
        }
        stage('Build image') {
            steps {
                sh('docker build -t myapp:' + env.BUILD_NUMBER + ' .')
            }
        }
        stage('Test') {
            steps {
                sh 'docker rm -f myapp-test || true'
                sh('docker run -d --name myapp-test -p 8097:' + env.APP_PORT + ' myapp:' + env.BUILD_NUMBER)
                sh 'for i in 1 2 3 4 5 6 7 8 9 10; do curl -sf http://localhost:8097 > /dev/null && exit 0; sleep 3; done; exit 1'
                echo 'Test passed: the app answered on port 8097'
            }
            post {
                always {
                    sh 'docker logs myapp-test || true'
                    sh 'docker rm -f myapp-test || true'
                }
            }
        }
        stage('Deploy') {
            steps {
                sh 'docker rm -f myapp-live || true'
                sh('docker run -d --name myapp-live -p 8098:' + env.APP_PORT + ' myapp:' + env.BUILD_NUMBER)
                echo 'Deployed build ' + env.BUILD_NUMBER + ' on port 8098'
            }
        }
    }
    post {
        success {
            echo 'Release done. Your app is live.'
        }
        failure {
            echo 'Release FAILED. Look for the red stage.'
        }
    }
}

